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
//! every one of which is newer than the watch. When the newest event cannot
//! be found, the watch does not start without a boundary: it tries again on
//! the next tick.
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
    EvtSubscribeStartAfterBookmark, EvtSubscribeStartAtOldestRecord, EvtSystemEventID, EvtSystemKeywords,
    EvtSystemLevel, EvtSystemProviderName, EvtUpdateBookmark, EvtVarTypeByte, EvtVarTypeHexInt64, EvtVarTypeString,
    EvtVarTypeUInt16,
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

/// A new bookmark at `event`.
fn bookmark_at(event: &EvtHandle) -> Result<EvtHandle, String> {
    // SAFETY: no XML: a new, empty bookmark.
    let bookmark = EvtHandle::new(unsafe { EvtCreateBookmark(null()) }).ok_or_else(|| os_error_text(last_error()))?;
    // SAFETY: both handles are open.
    if unsafe { EvtUpdateBookmark(bookmark.0, event.0) } == 0 {
        return Err(os_error_text(last_error()));
    }
    Ok(bookmark)
}

/// The query that selects the events in a channel a watch reads: `null`,
/// every event, unless `filter` (a NUL-terminated XPath query) narrows it.
fn query_ptr(filter: Option<&[u16]>) -> *const u16 {
    filter.map_or(null(), <[u16]>::as_ptr)
}

/// A bookmark at the newest event `filter` selects in `channel`; `None` when
/// it has none.
fn bookmark_newest(channel: &str, filter: Option<&[u16]>) -> Result<Option<EvtHandle>, String> {
    let path = wide(channel);
    // SAFETY: the local session, a NUL-terminated channel name and query (or
    // none, for every event), newest first.
    let query = EvtHandle::new(unsafe {
        EvtQuery(
            0,
            path.as_ptr(),
            query_ptr(filter),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    })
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
    let Some(event) = EvtHandle::new(event) else {
        return Ok(None);
    };
    // Bookmarked while `query` is open: closing a query also closes the
    // events it returned (EvtClose). `event` is dropped before `query`.
    bookmark_at(&event).map(Some)
}

/// Subscribes to the events `filter` selects in `channel`: after `bookmark`
/// when there is one, otherwise at the oldest (there were none when the watch
/// started).
fn subscribe(channel: &str, filter: Option<&[u16]>, bookmark: Option<&EvtHandle>) -> Result<Subscription, String> {
    // SAFETY: default security, no name; a manual-reset event, initially signalled.
    let event = unsafe { CreateEventW(null(), 1, 1, null()) };
    if event.is_null() {
        return Err(os_error_text(last_error()));
    }
    // SAFETY: `event` is a new handle that nothing else owns.
    let signal = unsafe { OwnedHandle::from_raw_handle(event) };
    let channel = wide(channel);
    let (flags, bookmark) = match bookmark {
        Some(bookmark) => (EvtSubscribeStartAfterBookmark, bookmark.0),
        None => (EvtSubscribeStartAtOldestRecord, 0),
    };
    // SAFETY: the local session; `signal` and `bookmark` are open handles and
    // `channel` and the query (if any) are NUL-terminated. No callback makes
    // this a pull subscription read with EvtNext.
    let raw = unsafe {
        EvtSubscribe(
            0,
            signal.as_raw_handle(),
            channel.as_ptr(),
            query_ptr(filter),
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
    /// started. `None` once started only when the channel was empty then.
    bookmark: Option<EvtHandle>,
    /// True once the watch has found where the channel ended when it started.
    started: bool,
    /// A NUL-terminated XPath query narrowing the channel to the events it
    /// selects. Always `None` (every event) outside tests, which use it to
    /// read part of a channel as a channel of its own.
    filter: Option<Vec<u16>>,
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
            started: false,
            filter: None,
            render_context: None,
            publishers: HashMap::new(),
        }
    }

    /// Queues the matches among the events written since the last tick. The
    /// first tick only subscribes, so a new watch starts at the newest event.
    pub(super) fn poll(&mut self, config: &LogMonitorConfig, location: &str, pending: &mut Vec<LogMatch>) {
        if self.subscription.is_none() {
            let starting = !self.started;
            if starting {
                match bookmark_newest(&self.channel, self.filter.as_deref()) {
                    Ok(bookmark) => {
                        self.bookmark = bookmark;
                        self.started = true;
                    }
                    Err(error) => {
                        log::warn!(
                            "LogCollector cannot find the newest Event Log event channel={} error={error}; trying again",
                            self.channel
                        );
                        return;
                    }
                }
            }
            match subscribe(&self.channel, self.filter.as_deref(), self.bookmark.as_ref()) {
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

    /// Moves the bookmark to `event`. When it cannot, the bookmark stays
    /// where it was, so a new subscription reads some events again rather
    /// than skip any.
    fn remember(&mut self, event: &EvtHandle) {
        let moved = match self.bookmark.as_ref() {
            // SAFETY: both handles are open.
            Some(bookmark) => match unsafe { EvtUpdateBookmark(bookmark.0, event.0) } {
                0 => Err(os_error_text(last_error())),
                _ => Ok(()),
            },
            None => bookmark_at(event).map(|bookmark| self.bookmark = Some(bookmark)),
        };
        if let Err(error) = moved {
            log::debug!(
                "LogCollector cannot update the Event Log bookmark channel={} error={error}",
                self.channel
            );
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
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, EVENTLOG_WARNING_TYPE, RegisterEventSourceW, ReportEventW,
    };

    /// Writes a warning to the Application log under an unregistered source,
    /// as the integration tests do.
    fn report(text: &str) {
        report_as("TheWatcherAgentTest", text);
    }

    /// Writes a warning to the Application log under the unregistered
    /// `source`, which becomes the event's provider name.
    fn report_as(source: &str, text: &str) {
        let source = wide(source);
        // SAFETY: the local computer and a NUL-terminated source name.
        let log = unsafe { RegisterEventSourceW(null(), source.as_ptr()) };
        assert!(!log.is_null(), "RegisterEventSourceW failed");
        let text = wide(text);
        let strings = [text.as_ptr()];
        // SAFETY: an open event source and one NUL-terminated string; no SID, no data.
        let written = unsafe {
            ReportEventW(
                log,
                EVENTLOG_WARNING_TYPE,
                0,
                4400,
                null_mut(),
                1,
                0,
                strings.as_ptr(),
                null(),
            )
        };
        // SAFETY: the handle RegisterEventSourceW returned, closed once.
        unsafe { DeregisterEventSource(log) };
        assert!(written != 0, "ReportEventW failed");
    }

    /// The first event `results` (a query or subscription) gives; `None` when
    /// it gives none within a few seconds.
    fn first_event(results: &EvtHandle) -> Option<EvtHandle> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let mut event: EVT_HANDLE = 0;
            let mut returned = 0u32;
            // SAFETY: an open query or subscription and room for one handle;
            // waits up to 100 ms.
            if unsafe { EvtNext(results.0, 1, &mut event, 100, 0, &mut returned) } != 0 {
                return EvtHandle::new(event);
            }
        }
        None
    }

    #[test]
    fn given_no_bookmark_when_subscribed_then_the_first_event_is_the_oldest_in_the_channel() {
        // GIVEN the oldest event in the Application channel (which has at least one)
        report("twtest-oldest: so the channel is not empty");
        let path = wide("Application");
        // SAFETY: the local session, a NUL-terminated channel name, every event, oldest first.
        let query = EvtHandle::new(unsafe { EvtQuery(0, path.as_ptr(), null(), EvtQueryChannelPath) }).expect("query");
        let oldest = first_event(&query).expect("the oldest event");
        // Rendered while `query` is open: closing it closes its events.
        let oldest = render_xml(&oldest).expect("its XML");

        // WHEN subscribed without a bookmark, as a watch whose channel was
        // empty when it started is subscribed again after an error
        let subscription = subscribe("Application", None, None).expect("subscribe");
        let first = first_event(&subscription.handle).expect("an event");

        // THEN the subscription starts at the oldest event: every event in the
        // channel, all of them written since such a watch started, is read
        assert_eq!(render_xml(&first), Some(oldest));
    }

    #[test]
    fn given_a_subscription_lost_before_its_first_event_when_opened_again_then_events_written_meanwhile_are_read() {
        // GIVEN a watch on the Application channel that has subscribed but read nothing
        let token = format!("twtest-recover-{}-{:?}", std::process::id(), Instant::now());
        let config = LogMonitorConfig {
            pattern: regex::escape(&token),
            indicator_name: "recover".to_string(),
            severity: "amber".to_string(),
            source: "eventlog".to_string(),
            target: "Application".to_string(),
            ..LogMonitorConfig::default()
        };
        let regex = Regex::new(&config.pattern).expect("pattern");
        let mut watch = EventLogWatch::new("Application".to_string(), regex);
        let mut pending = Vec::new();
        watch.poll(&config, "eventlog:Application", &mut pending);
        assert!(watch.subscription.is_some() && watch.bookmark.is_some());

        // WHEN the subscription is lost, as after a read error, and an event is
        // written before it is opened again
        watch.queued.clear();
        watch.subscription = None;
        report(&format!("written while unsubscribed {token}"));
        let deadline = Instant::now() + Duration::from_secs(10);
        while pending.is_empty() && Instant::now() < deadline {
            watch.poll(&config, "eventlog:Application", &mut pending);
            std::thread::sleep(Duration::from_millis(100));
        }

        // THEN the new subscription starts where the watch started, so it reads the event
        assert_eq!(pending.len(), 1, "{pending:?}");
        assert!(pending[0].matched_line.contains(&token));
    }

    /// Polls until `pending` holds `count` matches or a few seconds pass.
    fn poll_until(watch: &mut EventLogWatch, config: &LogMonitorConfig, pending: &mut Vec<LogMatch>, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while pending.len() < count && Instant::now() < deadline {
            watch.poll(config, "eventlog:Application", pending);
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn given_a_watch_started_on_an_empty_channel_when_its_subscription_is_lost_then_events_written_meanwhile_are_read()
    {
        // GIVEN a watch started on a channel with no events: the Application
        // channel narrowed to an event source nothing has written under yet
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let source = format!("twtest-empty-{}-{nanos}", std::process::id());
        let config = LogMonitorConfig {
            pattern: regex::escape(&source),
            indicator_name: "empty".to_string(),
            severity: "amber".to_string(),
            source: "eventlog".to_string(),
            target: "Application".to_string(),
            ..LogMonitorConfig::default()
        };
        let regex = Regex::new(&config.pattern).expect("pattern");
        let mut watch = EventLogWatch::new("Application".to_string(), regex);
        watch.filter = Some(wide(&format!("*[System[Provider[@Name='{source}']]]")));
        let mut pending = Vec::new();
        watch.poll(&config, "eventlog:Application", &mut pending);
        assert!(watch.subscription.is_some(), "subscribed");
        assert!(
            watch.bookmark.is_none(),
            "the narrowed channel had no newest event to start after"
        );

        // WHEN the subscription is lost before any event arrives, as after a
        // read error, and an event is written before it is opened again
        watch.subscription = None;
        report_as(&source, "first, written while unsubscribed");
        poll_until(&mut watch, &config, &mut pending, 1);
        // AND it is lost again after reading that one, and another is written meanwhile
        watch.queued.clear();
        watch.subscription = None;
        report_as(&source, "second, written while unsubscribed");
        poll_until(&mut watch, &config, &mut pending, 2);

        // THEN both are read, once each and in order
        let lines: Vec<_> = pending.iter().map(|m| m.matched_line.as_str()).collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("first, written while unsubscribed"), "{lines:?}");
        assert!(lines[1].contains("second, written while unsubscribed"), "{lines:?}");
    }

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
