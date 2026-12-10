//! Windows Event Log channels as a log-monitor source.
//!
//! Each watch holds a pull subscription to one channel (`EvtSubscribe` with a
//! signal event and no callback) and takes the events that arrived since the
//! last tick with `EvtNext`, without waiting: the collection thread polls, as
//! it does for files, and no thread of Windows' calls into the agent. A new
//! watch bookmarks the channel's newest event and subscribes after it, so
//! switching a monitor on does not replay the channel's history. The bookmark
//! then follows the last event read, so a subscription that fails (the Event
//! Log service restarted) is opened again after it, even when it failed
//! before reading its first event. A channel that is empty when the watch
//! starts has nothing to bookmark; it is opened again from its oldest event,
//! every one of which is newer than the watch.
//!
//! Each event is matched as one line:
//! `[<level>] <event id> <provider>: <message>`, the message formatted from
//! the provider's message file as Event Viewer shows it. When Windows cannot
//! format it (the provider's message file is not installed), the event's XML
//! stands in for the message.

use std::collections::{HashMap, VecDeque};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use regex::bytes::Regex;
use windows_sys::Win32::Foundation::{
    ERROR_EVT_MAX_INSERTS_REACHED, ERROR_EVT_UNRESOLVED_PARAMETER_INSERT, ERROR_EVT_UNRESOLVED_VALUE_INSERT,
    ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError, WIN32_ERROR,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EVT_VARIANT, EvtClose, EvtCreateBookmark, EvtCreateRenderContext, EvtFormatMessage,
    EvtFormatMessageEvent, EvtNext, EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRender, EvtRenderContextSystem, EvtRenderEventValues, EvtRenderEventXml, EvtSubscribe,
    EvtSubscribeStartAfterBookmark, EvtSubscribeStartAtOldestRecord, EvtSubscribeToFutureEvents, EvtSystemEventID,
    EvtSystemKeywords, EvtSystemLevel, EvtSystemProviderName, EvtUpdateBookmark, EvtVarTypeByte, EvtVarTypeHexInt64,
    EvtVarTypeString, EvtVarTypeUInt16,
};
use windows_sys::Win32::System::Threading::CreateEventW;

use super::{EntryBudget, emit_if_match, entry_line};
use crate::collector_config::LogMonitorConfig;
use crate::proto::LogMatch;

/// Events taken from a subscription per `EvtNext` call, at most.
const BATCH: usize = 64;

/// Providers whose message metadata one watch keeps open, at most; the cache
/// starts again when a channel has more.
const MAX_PUBLISHERS: usize = 256;

/// `WINEVENT_KEYWORD_AUDIT_FAILURE` and `WINEVENT_KEYWORD_AUDIT_SUCCESS`: the
/// Security channel marks its events with these instead of a level.
const KEYWORD_AUDIT_FAILURE: u64 = 0x0010_0000_0000_0000;
const KEYWORD_AUDIT_SUCCESS: u64 = 0x0020_0000_0000_0000;

fn last_error() -> WIN32_ERROR {
    // SAFETY: reads the calling thread's last-error value; no preconditions.
    unsafe { GetLastError() }
}

fn os_error_text(code: WIN32_ERROR) -> String {
    std::io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX)).to_string()
}

/// `text` as a NUL-terminated UTF-16 string.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The UTF-16 text in `buffer` up to its first NUL, invalid units replaced.
fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&unit| unit == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

/// An Event Log handle (a subscription, event, bookmark, render context or
/// publisher), closed when dropped.
struct EvtHandle(EVT_HANDLE);

impl EvtHandle {
    fn new(raw: EVT_HANDLE) -> Option<Self> {
        // Not `then_some(Self(raw))`: that would make, and drop, `Self(0)`, and
        // `EvtClose(0)` would overwrite the last error a caller is about to read.
        if raw == 0 { None } else { Some(Self(raw)) }
    }
}

impl Drop for EvtHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is open and owned here alone, so it is closed once.
        unsafe { EvtClose(self.0) };
    }
}

/// A pull subscription and the event Windows signals when it has events. The
/// subscription is declared first so it closes before its event.
struct Subscription {
    handle: EvtHandle,
    _signal: OwnedHandle,
}

/// Where a subscription without a bookmark starts.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Unmarked {
    /// At events written from now on.
    Future,
    /// At the oldest event in the channel.
    Oldest,
}

/// The newest event in `channel`; `None` when it has none.
fn newest_event(channel: &str) -> Result<Option<EvtHandle>, String> {
    let path = wide(channel);
    // SAFETY: the local session, a NUL-terminated channel name, and no query
    // (every event), newest first.
    let query =
        EvtHandle::new(unsafe { EvtQuery(0, path.as_ptr(), null(), EvtQueryChannelPath | EvtQueryReverseDirection) })
            .ok_or_else(|| os_error_text(last_error()))?;
    let mut event: EVT_HANDLE = 0;
    let mut returned = 0u32;
    // SAFETY: an open query and room for one handle; a zero timeout returns at once.
    if unsafe { EvtNext(query.0, 1, &mut event, 0, 0, &mut returned) } == 0 {
        let error = last_error();
        return if error == ERROR_NO_MORE_ITEMS {
            Ok(None)
        } else {
            Err(os_error_text(error))
        };
    }
    Ok(EvtHandle::new(event))
}

/// Subscribes to `channel`: after `bookmark` when there is one, otherwise
/// where `unmarked` says.
fn subscribe(channel: &str, bookmark: Option<&EvtHandle>, unmarked: Unmarked) -> Result<Subscription, String> {
    // SAFETY: default security, no name; a manual-reset event, initially signalled.
    let event = unsafe { CreateEventW(null(), 1, 1, null()) };
    if event.is_null() {
        return Err(os_error_text(last_error()));
    }
    // SAFETY: `event` is a new handle that nothing else owns.
    let signal = unsafe { OwnedHandle::from_raw_handle(event) };
    let channel = wide(channel);
    let (flags, bookmark) = match (bookmark, unmarked) {
        (Some(bookmark), _) => (EvtSubscribeStartAfterBookmark, bookmark.0),
        (None, Unmarked::Future) => (EvtSubscribeToFutureEvents, 0),
        (None, Unmarked::Oldest) => (EvtSubscribeStartAtOldestRecord, 0),
    };
    // SAFETY: the local session; `signal` and `bookmark` are open handles and
    // `channel` is NUL-terminated. No query selects every event, and no
    // callback makes this a pull subscription read with EvtNext.
    let raw = unsafe {
        EvtSubscribe(
            0,
            signal.as_raw_handle(),
            channel.as_ptr(),
            null(),
            bookmark,
            null(),
            None,
            flags,
        )
    };
    match EvtHandle::new(raw) {
        Some(handle) => Ok(Subscription {
            handle,
            _signal: signal,
        }),
        None => Err(os_error_text(last_error())),
    }
}

/// The parts of an event's System section the matched line starts with.
#[derive(Debug, Default, PartialEq)]
struct SystemValues {
    provider: String,
    event_id: Option<u16>,
    level: Option<u8>,
    keywords: u64,
}

/// The level as Event Viewer names it; Security audits by their keyword.
fn level_name(values: &SystemValues) -> String {
    if values.keywords & KEYWORD_AUDIT_FAILURE != 0 {
        return "Audit Failure".to_string();
    }
    if values.keywords & KEYWORD_AUDIT_SUCCESS != 0 {
        return "Audit Success".to_string();
    }
    match values.level {
        Some(1) => "Critical".to_string(),
        Some(2) => "Error".to_string(),
        Some(3) => "Warning".to_string(),
        Some(0 | 4) | None => "Information".to_string(),
        Some(5) => "Verbose".to_string(),
        Some(level) => format!("Level {level}"),
    }
}

/// The line an event is matched as.
fn event_line(values: &SystemValues, message: &str) -> String {
    let event_id = values.event_id.map(|id| id.to_string()).unwrap_or_default();
    format!("[{}] {event_id} {}: {message}", level_name(values), values.provider)
}

fn is_partial_message(error: WIN32_ERROR) -> bool {
    matches!(
        error,
        ERROR_EVT_UNRESOLVED_VALUE_INSERT | ERROR_EVT_UNRESOLVED_PARAMETER_INSERT | ERROR_EVT_MAX_INSERTS_REACHED
    )
}

/// The event's message as its provider's message file words it. A message
/// with an insert Windows could not resolve is kept as far as it got. `None`
/// when there is no message to format.
fn format_message(metadata: &EvtHandle, event: &EvtHandle) -> Option<String> {
    let mut used = 0u32;
    // SAFETY: a sizing call: no buffer, and `used` receives the size needed.
    let sized = unsafe {
        EvtFormatMessage(
            metadata.0,
            event.0,
            0,
            0,
            null(),
            EvtFormatMessageEvent,
            0,
            null_mut(),
            &mut used,
        )
    };
    if sized != 0 {
        return Some(String::new());
    }
    let error = last_error();
    if used == 0 || (error != ERROR_INSUFFICIENT_BUFFER && !is_partial_message(error)) {
        return None;
    }
    let mut buffer = vec![0u16; used as usize];
    // SAFETY: `buffer` holds `used` UTF-16 units, the size the sizing call asked for.
    let formatted = unsafe {
        EvtFormatMessage(
            metadata.0,
            event.0,
            0,
            0,
            null(),
            EvtFormatMessageEvent,
            used,
            buffer.as_mut_ptr(),
            &mut used,
        )
    };
    (formatted != 0 || is_partial_message(last_error())).then(|| from_wide(&buffer))
}

/// The event as XML, as Event Viewer's XML view shows it.
fn render_xml(event: &EvtHandle) -> Option<String> {
    let (mut used, mut count) = (0u32, 0u32);
    // SAFETY: a sizing call: no buffer, and `used` receives the size needed in bytes.
    let sized = unsafe { EvtRender(0, event.0, EvtRenderEventXml, 0, null_mut(), &mut used, &mut count) };
    if sized != 0 || last_error() != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    let mut buffer = vec![0u16; (used as usize).div_ceil(2)];
    let size = u32::try_from(buffer.len() * 2).ok()?;
    // SAFETY: `buffer` holds `size` bytes, at least the `used` the sizing call asked for.
    let rendered = unsafe {
        EvtRender(
            0,
            event.0,
            EvtRenderEventXml,
            size,
            buffer.as_mut_ptr().cast(),
            &mut used,
            &mut count,
        )
    };
    (rendered != 0).then(|| from_wide(&buffer))
}

/// Opens a provider's message metadata; `None` when it is not installed here.
fn open_publisher(provider: &str) -> Option<EvtHandle> {
    if provider.is_empty() {
        return None;
    }
    let provider = wide(provider);
    // SAFETY: the local session, a NUL-terminated provider name, its own
    // message file and the caller's locale.
    EvtHandle::new(unsafe { EvtOpenPublisherMetadata(0, provider.as_ptr(), null(), 0, 0) })
}

/// One Event Log monitor: its channel, compiled pattern and read position.
pub(super) struct EventLogWatch {
    channel: String,
    regex: Regex,
    /// Events taken from the subscription that the tick's budget left unread;
    /// the next tick reads them first. Declared before the subscription, so
    /// they close first.
    queued: VecDeque<EvtHandle>,
    /// `None` until the first tick, and again after a read error (the next
    /// tick subscribes again after `bookmark`).
    subscription: Option<Subscription>,
    /// The last event read; before the first, the newest event when the watch
    /// started.
    bookmark: Option<EvtHandle>,
    /// Where a subscription starts while there is no bookmark; `None` until
    /// the watch first subscribes.
    unmarked: Option<Unmarked>,
    render_context: Option<EvtHandle>,
    /// Message metadata by provider; `None` for a provider that is not installed.
    publishers: HashMap<String, Option<EvtHandle>>,
}

impl std::fmt::Debug for EventLogWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventLogWatch")
            .field("channel", &self.channel)
            .field("subscribed", &self.subscription.is_some())
            .finish_non_exhaustive()
    }
}

impl EventLogWatch {
    pub(super) fn new(channel: String, regex: Regex) -> Self {
        Self {
            channel,
            regex,
            queued: VecDeque::new(),
            subscription: None,
            bookmark: None,
            unmarked: None,
            render_context: None,
            publishers: HashMap::new(),
        }
    }

    /// Queues the matches among the events written since the last tick. The
    /// first tick only subscribes, so a new watch starts at the newest event.
    pub(super) fn poll(&mut self, config: &LogMonitorConfig, location: &str, pending: &mut Vec<LogMatch>) {
        if self.subscription.is_none() {
            let starting = self.unmarked.is_none();
            let unmarked = match self.unmarked {
                Some(unmarked) => unmarked,
                None => {
                    let unmarked = self.mark_start();
                    self.unmarked = Some(unmarked);
                    unmarked
                }
            };
            match subscribe(&self.channel, self.bookmark.as_ref(), unmarked) {
                Ok(subscription) => self.subscription = Some(subscription),
                Err(error) => {
                    log::warn!(
                        "LogCollector cannot subscribe to the Event Log channel={} error={error}",
                        self.channel
                    );
                    return;
                }
            }
            if starting {
                return;
            }
        }
        if let Err(error) = self.read(config, location, pending) {
            log::warn!(
                "LogCollector Event Log read failed channel={} error={error}; subscribing again",
                self.channel
            );
            // Not read, so the bookmark is before them: the new subscription
            // takes them again.
            self.queued.clear();
            self.subscription = None;
        }
    }

    /// Bookmarks the channel's newest event, where a new watch starts, and
    /// says where a subscription starts while nothing is bookmarked.
    fn mark_start(&mut self) -> Unmarked {
        match newest_event(&self.channel) {
            Ok(Some(event)) => {
                self.remember(&event);
                Unmarked::Future
            }
            // Every event the channel gets is newer than the watch.
            Ok(None) => Unmarked::Oldest,
            Err(error) => {
                log::debug!(
                    "LogCollector cannot find the newest Event Log event channel={} error={error}",
                    self.channel
                );
                Unmarked::Future
            }
        }
    }

    /// Reads events until the subscription has no more or the tick's budget is
    /// spent. The budget is checked before each event; events taken from the
    /// subscription but not read wait in `queued` for the next tick.
    fn read(&mut self, config: &LogMonitorConfig, location: &str, pending: &mut Vec<LogMatch>) -> Result<(), String> {
        let mut budget = EntryBudget::new();
        loop {
            while budget.entries_left() > 0 {
                let Some(event) = self.queued.pop_front() else {
                    break;
                };
                self.remember(&event);
                let text = self.event_text(&event);
                let line = entry_line(&text);
                let matched = emit_if_match(line.as_bytes(), &self.regex, config, location, pending);
                // The bytes read, not the folded line: a message of mostly
                // white space folds to little but still cost its whole length.
                budget.record(text.len(), matched);
            }
            let want = budget.entries_left().min(BATCH);
            if want == 0 || self.take(want)? == 0 {
                return Ok(());
            }
        }
    }

    /// Takes up to `want` (at most `BATCH`) events from the subscription into
    /// `queued`; 0 when it has none for now.
    fn take(&mut self, want: usize) -> Result<usize, String> {
        let Some(subscription) = self.subscription.as_ref().map(|s| s.handle.0) else {
            return Ok(0);
        };
        let want = want.min(BATCH);
        let mut raw = [0 as EVT_HANDLE; BATCH];
        let mut returned = 0u32;
        // SAFETY: an open subscription; `raw` has room for `want` (<= BATCH)
        // handles; a zero timeout returns at once.
        let ok = unsafe { EvtNext(subscription, want as u32, raw.as_mut_ptr(), 0, 0, &mut returned) };
        if ok == 0 {
            let error = last_error();
            return if matches!(error, ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT) {
                Ok(0)
            } else {
                Err(os_error_text(error))
            };
        }
        let returned = (returned as usize).min(want);
        // Owned at once, so every handle is closed whether it is read or not.
        self.queued
            .extend(raw[..returned].iter().filter_map(|&event| EvtHandle::new(event)));
        Ok(returned)
    }

    /// Moves the bookmark to `event`.
    fn remember(&mut self, event: &EvtHandle) {
        if self.bookmark.is_none() {
            // SAFETY: no XML: a new, empty bookmark.
            self.bookmark = EvtHandle::new(unsafe { EvtCreateBookmark(null()) });
        }
        if let Some(bookmark) = &self.bookmark {
            // SAFETY: both handles are open.
            if unsafe { EvtUpdateBookmark(bookmark.0, event.0) } == 0 {
                log::debug!(
                    "LogCollector cannot update the Event Log bookmark channel={} error={}",
                    self.channel,
                    os_error_text(last_error())
                );
            }
        }
    }

    fn event_text(&mut self, event: &EvtHandle) -> String {
        let values = self.system_values(event).unwrap_or_default();
        let message = self
            .message(&values.provider, event)
            .or_else(|| render_xml(event))
            .unwrap_or_default();
        event_line(&values, &message)
    }

    fn message(&mut self, provider: &str, event: &EvtHandle) -> Option<String> {
        if self.publishers.len() >= MAX_PUBLISHERS && !self.publishers.contains_key(provider) {
            self.publishers.clear();
        }
        let metadata = self
            .publishers
            .entry(provider.to_string())
            .or_insert_with(|| open_publisher(provider));
        format_message(metadata.as_ref()?, event)
    }

    /// The provider, event id, level and keywords of `event`.
    fn system_values(&mut self, event: &EvtHandle) -> Option<SystemValues> {
        if self.render_context.is_none() {
            // SAFETY: no value paths: a context that renders the System section.
            self.render_context = EvtHandle::new(unsafe { EvtCreateRenderContext(0, null(), EvtRenderContextSystem) });
        }
        let context = self.render_context.as_ref()?.0;
        let (mut used, mut count) = (0u32, 0u32);
        // SAFETY: a sizing call: no buffer, and `used` receives the size needed in bytes.
        let sized = unsafe {
            EvtRender(
                context,
                event.0,
                EvtRenderEventValues,
                0,
                null_mut(),
                &mut used,
                &mut count,
            )
        };
        if sized != 0 || last_error() != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        // Rendered as an array of variants followed by the strings they point at,
        // so the buffer is allocated as variants for their alignment.
        let slots = (used as usize).div_ceil(size_of::<EVT_VARIANT>());
        let mut buffer = vec![EVT_VARIANT::default(); slots];
        let size = u32::try_from(slots * size_of::<EVT_VARIANT>()).ok()?;
        // SAFETY: `buffer` holds `size` bytes, at least the `used` the sizing call asked for.
        let rendered = unsafe {
            EvtRender(
                context,
                event.0,
                EvtRenderEventValues,
                size,
                buffer.as_mut_ptr().cast(),
                &mut used,
                &mut count,
            )
        };
        if rendered == 0 {
            return None;
        }
        let values = &buffer[..(count as usize).min(slots)];
        let value = |id: i32, kind: i32| {
            usize::try_from(id)
                .ok()
                .and_then(|index| values.get(index))
                .filter(|variant| variant.Type == kind as u32)
        };
        let provider = value(EvtSystemProviderName, EvtVarTypeString)
            // SAFETY: a string variant points at a NUL-terminated string inside `buffer`.
            .map(|variant| unsafe { wide_c_string(variant.Anonymous.StringVal) })
            .unwrap_or_default();
        // SAFETY (the three union reads below): `value` returned the variant
        // only when its type is the one whose union field is read.
        let event_id = value(EvtSystemEventID, EvtVarTypeUInt16)
            // SAFETY: see above.
            .map(|variant| unsafe { variant.Anonymous.UInt16Val });
        let level = value(EvtSystemLevel, EvtVarTypeByte)
            // SAFETY: see above.
            .map(|variant| unsafe { variant.Anonymous.ByteVal });
        let keywords = value(EvtSystemKeywords, EvtVarTypeHexInt64)
            // SAFETY: see above.
            .map_or(0, |variant| unsafe { variant.Anonymous.UInt64Val });
        Some(SystemValues {
            provider,
            event_id,
            level,
            keywords,
        })
    }
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
/// `text` is null or points at a NUL-terminated UTF-16 string.
unsafe fn wide_c_string(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    // SAFETY: the string is NUL-terminated, so every unit up to the NUL is readable.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: the `length` units before the NUL were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(level: Option<u8>, keywords: u64) -> SystemValues {
        SystemValues {
            provider: "Service Control Manager".to_string(),
            event_id: Some(7031),
            level,
            keywords,
        }
    }

    #[test]
    fn given_system_values_when_an_event_line_is_built_then_it_reads_level_id_provider_and_message() {
        // GIVEN an error event from the Service Control Manager
        // WHEN its line is built
        // THEN the level, event id and provider lead, for patterns to anchor on
        assert_eq!(
            event_line(&values(Some(2), 0), "The Spooler service terminated unexpectedly."),
            "[Error] 7031 Service Control Manager: The Spooler service terminated unexpectedly."
        );
    }

    #[test]
    fn given_levels_and_audit_keywords_when_named_then_they_read_as_event_viewer_shows_them() {
        assert_eq!(level_name(&values(Some(1), 0)), "Critical");
        assert_eq!(level_name(&values(Some(3), 0)), "Warning");
        assert_eq!(level_name(&values(Some(0), 0)), "Information");
        assert_eq!(level_name(&values(Some(4), 0)), "Information");
        assert_eq!(level_name(&values(None, 0)), "Information");
        assert_eq!(level_name(&values(Some(5), 0)), "Verbose");
        assert_eq!(level_name(&values(Some(9), 0)), "Level 9");
        // Security audits carry level 0 and say success or failure in their keywords.
        assert_eq!(level_name(&values(Some(0), KEYWORD_AUDIT_FAILURE)), "Audit Failure");
        assert_eq!(level_name(&values(Some(0), KEYWORD_AUDIT_SUCCESS)), "Audit Success");
    }
}
