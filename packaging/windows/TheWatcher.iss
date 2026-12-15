; One script, two installers. THEWATCHER_COMPONENT picks the component, so the
; server and the agent are always separate packages:
;   THEWATCHER_COMPONENT=server  builds TheWatcher-server-<version>-windows.exe
;   THEWATCHER_COMPONENT=agent   builds TheWatcher-agent-<version>-windows.exe
; Each has its own AppId and name, so they install, upgrade and uninstall
; independently, and each manages only its own service. They share the {app}
; root and the configuration directory under {commonappdata}\TheWatcher.
;
; Installing sets the service up, so there are no manual steps afterwards:
;   server  creates its config (CURVE key pair, API on loopback; each tenant's
;           enrollment token is in the database), registers the service with
;           restart-on-failure, opens
;           TCP 5555 and 5556 for the agents on the Domain and Private firewall
;           profiles (first install only), and starts it.
;   agent   asks for the server address and enrollment token on a wizard page, or
;           takes /SERVER=<host> and the ENROLLMENT_TOKEN environment variable for
;           a silent install (never a /TOKEN= switch: Setup's /LOG= writes its whole
;           command line to the log), creates
;           its config, registers the service and starts it. Without an address
;           the service is registered with a manual start type and not started.
; An upgrade keeps every existing config and firewall rule and restarts only the
; services that were running. See docs/installation.md.
#define AppName "TheWatcher"
; The inbound rule the server installer adds and its uninstaller removes.
#define FirewallRuleName "TheWatcher server (agents)"
#define AppVersion GetEnv("THEWATCHER_VERSION")
#if AppVersion == ""
#define AppVersion "0.13.0"
#endif
#define Component GetEnv("THEWATCHER_COMPONENT")
#if (Component != "server") && (Component != "agent")
#error Set THEWATCHER_COMPONENT to server or agent before compiling, for example: set THEWATCHER_COMPONENT=server
#endif

[Setup]
#if Component == "server"
AppId={{B94E273C-BD27-4184-82A2-8F6726F6DE2E}
AppName={#AppName} Server
#else
AppId={{0EDA80FF-F84A-44C5-B376-F3017E8EE1E6}
AppName={#AppName} Agent
#endif
AppVersion={#AppVersion}
DefaultDirName={autopf}\TheWatcher
DefaultGroupName=TheWatcher
OutputBaseFilename=TheWatcher-{#Component}-{#AppVersion}-windows
OutputDir=dist
ArchitecturesInstallIn64BitMode=x64
PrivilegesRequired=admin
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Files]
; The binary is built with /MD, so it needs the Visual C++ runtime. The release
; workflow stages the toolchain's redistributable DLLs in release-stage\crt and
; they are installed beside the executable (app-local deployment). Absent in a
; local build, hence skipifsourcedoesntexist.
#if Component == "server"
; The server is the Rust build (server-rs/), which the release workflow stages here.
Source: "..\..\release-stage\server\TheWatcherServer.exe"; DestDir: "{app}\server"; Flags: ignoreversion
Source: "..\..\dashboard\dist\*"; DestDir: "{app}\dashboard"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "..\..\release-stage\crt\*.dll"; DestDir: "{app}\server"; Flags: ignoreversion skipifsourcedoesntexist
#else
; The agent is the Rust build too (agent-rs/), staged beside the server's.
Source: "..\..\release-stage\agent\TheWatcherAgent.exe"; DestDir: "{app}\agent"; Flags: ignoreversion
Source: "..\..\release-stage\crt\*.dll"; DestDir: "{app}\agent"; Flags: ignoreversion skipifsourcedoesntexist
#endif

[Dirs]
; SEC-45: the config directory holds SERVER_SECRET_KEY, the Postgres DSN and
; AGENT_SECRET_KEY. Do NOT grant Users modify here — previous installers did,
; which let any local user read both CURVE secrets and edit configs consumed
; by SYSTEM services. SecureConfigDir (see [Code]) resets the ACL to SYSTEM
; and Administrators only. It runs from PrepareToInstall, before any file is
; touched, so a failure aborts the install cleanly. SIDs are used so it works on any Windows language.
Name: "{commonappdata}\TheWatcher"

[UninstallRun]
#if Component == "server"
Filename: "{app}\server\TheWatcherServer.exe"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""{#FirewallRuleName}"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveFirewallRule"
#else
Filename: "{app}\agent\TheWatcherAgent.exe"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated
#endif

[UninstallDelete]
; A replacement that never finished must not make a later install look like an upgrade.
#if Component == "server"
Type: files; Name: "{commonappdata}\TheWatcher\TheWatcherServer.replacing"
#else
Type: files; Name: "{commonappdata}\TheWatcher\TheWatcherAgent.replacing"
#endif

[Icons]
#if Component == "server"
Name: "{group}\TheWatcher Dashboard"; Filename: "{app}\dashboard\index.html"; Check: DashboardExists
#endif

[Code]
const
  // The Z85 alphabet of common/crypto.hpp; a CURVE key is 40 of these.
  Z85Alphabet = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#';
  // The AppId of the old installer that put the server and the agent in one
  // package (see InitializeSetup). Neither new installer uses it.
  LegacyAppId = '{B0EA81D4-B2A5-4F11-8D68-0D282E9BE3C3}';
  // Which service this installer owns. The code below only stops, registers,
  // restarts and reports on that one; the other is left alone.
#if Component == "server"
  InstallsServer = True;
  InstallsAgent = False;
#else
  InstallsServer = False;
  InstallsAgent = True;
#endif

var
  RegistrationError: String;
  // Services that were running before the upgrade but did not start again.
  StartError: String;
  PostInstallFailureText: String;
  // Set by PrepareToInstall for each service it stopped, so the service is
  // started again after the upgrade, or when the install is aborted.
  AgentWasRunning, ServerWasRunning: Boolean;
  // Set by PrepareToInstall: the service was registered before this install, so
  // this is an upgrade and not a first install.
  AgentExisted, ServerExisted: Boolean;
  // --init-config created the config during this install (it did not exist).
  AgentConfigCreatedNow, ServerConfigCreatedNow: Boolean;
  // The agent has no config and no server address was given: the service is
  // registered with a manual start type and left stopped.
  AgentNeedsConfig: Boolean;
  // The server address and enrollment token the agent is set up with: the wizard
  // page, or /SERVER= and the ENROLLMENT_TOKEN environment variable for a silent
  // install.
  AgentHost, AgentToken: String;
  AgentPage: TInputQueryWizardPage;
  // Text for the finished page that is not an error (shown, and logged).
  PostInstallNote: String;
  // True once the files are installed (ssPostInstall). DeinitializeSetup uses
  // it to tell an aborted install from a finished one.
  PostInstallReached: Boolean;
  // The built-in admin's first password (ADR-0016), when this install's
  // --init-config wrote a new one: shown on PasswordPage, never logged.
  InitialPassword: String;
  PasswordPage: TWizardPage;
  PasswordEdit: TNewEdit;

// True when sc query reports the service as STOPPED.
function ServiceIsStopped(const Name: String): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\cmd.exe'), '/C sc query ' + Name + ' | find "STOPPED" >nul', '', SW_HIDE,
                 ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

// True when sc query reports the service as RUNNING. A query that fails, or reports any other state
// (starting, stopping), is not a yes: it is for deciding that a start worked, and that needs a positive answer.
function ServiceIsRunning(const Name: String): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\cmd.exe'), '/C sc query ' + Name + ' | find "RUNNING" >nul', '', SW_HIDE,
                 ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

// Upgrades: stop the running services before any file is replaced, so the
// executables are not locked and the service registration can be deleted and
// recreated immediately afterwards.
// - A service that does not exist (fresh install) is skipped: sc query fails
//   with 1060 (ERROR_SERVICE_DOES_NOT_EXIST). So is one that is already
//   stopped.
// - Any other failure to query or stop an existing service aborts the install
//   with a message, so files are never replaced under a running service.
// `net stop` is only the request; the loop waits up to 30 seconds for sc query
// to report STOPPED. `net stop`'s own exit code is not used: it is also
// non-zero when the service was already stopped.
// WasRunning is set when the service existed and was not already stopped, so
// it can be started again after the upgrade or an aborted install.
function StopServiceIfPresent(const Name: String; var WasRunning: Boolean): String;
var
  ResultCode, I: Integer;
begin
  Result := '';
  WasRunning := False;
  if not Exec(ExpandConstant('{sys}\sc.exe'), 'query ' + Name, '', SW_HIDE,
              ewWaitUntilTerminated, ResultCode) then
  begin
    Result := 'Could not run sc.exe to check the ' + Name + ' service.';
    Exit;
  end;
  if ResultCode = 1060 then
    Exit;
  if ResultCode <> 0 then
  begin
    Result := 'Could not query the ' + Name + ' service (sc.exe exit code ' + IntToStr(ResultCode) + ').';
    Exit;
  end;
  if ServiceIsStopped(Name) then
    Exit;

  WasRunning := True;
  Exec(ExpandConstant('{sys}\net.exe'), 'stop ' + Name, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  for I := 1 to 30 do
  begin
    if ServiceIsStopped(Name) then
      Exit;
    Sleep(1000);
  end;
  Result := 'The ' + Name + ' service did not stop. Stop it manually and run the installer again.';
end;

// `net start` waits until the service reports RUNNING, or fails.
function StartServiceAgain(const Name: String): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\net.exe'), 'start ' + Name, '', SW_HIDE, ewWaitUntilTerminated, ResultCode)
            and (ResultCode = 0);
end;

// Starts a service again after an aborted install, if StopServiceIfPresent
// stopped it and it is still stopped. Returns a sentence for the abort
// message.
function RestartStoppedService(const Name: String; WasRunning: Boolean): String;
begin
  Result := '';
  if not WasRunning or not ServiceIsStopped(Name) then
    Exit;
  if StartServiceAgain(Name) then
    Result := ' The ' + Name + ' service was started again.'
  else
    Result := ' The ' + Name + ' service could not be started again; start it manually.';
end;

// Reads a KEY=VALUE config. An unreadable file aborts the install: carrying
// on would let the server start on a missing .conf and generate a new
// keypair.
procedure LoadConfigLines(const FileName: String; var Lines: TArrayOfString);
begin
  if not LoadStringsFromFile(FileName, Lines) then
    RaiseException('Could not read ' + FileName + '; the upgrade cannot preserve the server config.');
end;

// The value of Key, or '' when it is absent or empty. This mirrors the server
// parser (server-rs/src/config.rs): lines are trimmed, blank and '#' lines and
// lines without '=' are skipped, keys and values are trimmed, and a key that
// appears twice keeps its last value. A JSON file that merely mentions a key
// therefore does not match.
function ConfigValue(const Lines: TArrayOfString; const Key: String): String;
var
  I, P: Integer;
  Line: String;
begin
  Result := '';
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    Line := Trim(Lines[I]);
    if (Line = '') or (Line[1] = '#') then
      Continue;
    P := Pos('=', Line);
    if (P > 0) and (Trim(Copy(Line, 1, P - 1)) = Key) then
      Result := Trim(Copy(Line, P + 1, Length(Line)));
  end;
end;

// True when Value has the form of a CURVE key: 40 Z85 characters, which is
// what z85_decode in common/crypto.hpp accepts.
function IsZ85Key(const Value: String): Boolean;
var
  I: Integer;
begin
  Result := Length(Value) = 40;
  if not Result then
    Exit;
  for I := 1 to Length(Value) do
    if Pos(Copy(Value, I, 1), Z85Alphabet) = 0 then
    begin
      Result := False;
      Exit;
    end;
end;

function KeyProblem(const Lines: TArrayOfString; const Key: String): String;
var
  Value: String;
begin
  Result := '';
  Value := ConfigValue(Lines, Key);
  if Value = '' then
    Result := Key + ' is missing or empty'
  else if not IsZ85Key(Value) then
    Result := Key + ' is not a 40-character Z85 key';
end;

// Why the config in FileName cannot keep the server's CURVE identity, or ''
// when it can. Both keys are required: with only SERVER_SECRET_KEY the server
// loads an empty public key, runs without CURVE and sends no server key on
// enrollment, so agents that pinned the old key reject it. The message never
// contains a key value.
function ServerKeyProblem(const FileName: String): String;
var
  Lines: TArrayOfString;
  PublicProblem, SecretProblem: String;
begin
  LoadConfigLines(FileName, Lines);
  PublicProblem := KeyProblem(Lines, 'SERVER_PUBLIC_KEY');
  SecretProblem := KeyProblem(Lines, 'SERVER_SECRET_KEY');
  if (PublicProblem <> '') and (SecretProblem <> '') then
    Result := PublicProblem + ' and ' + SecretProblem
  else
    Result := PublicProblem + SecretProblem;
end;

// True when the service is registered. sc query exits 1060
// (ERROR_SERVICE_DOES_NOT_EXIST) for a missing service.
function ServiceExists(const Name: String): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), 'query ' + Name, '', SW_HIDE,
                 ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

// Exists only while a registration is being replaced: written before the old one is removed
// and deleted once the new one is in place. If the replacement stops half way (the old service
// is still marked for deletion, and the message says to close services.msc and run the installer
// again), the service is gone by the next run, which without this file would take itself for a
// first install: it would put back a firewall rule the administrator narrowed and start a
// service they had stopped. In the config directory, which only administrators can write to.
function ReplacingFile(const Name: String): String;
begin
  Result := ExpandConstant('{commonappdata}\TheWatcher\') + Name + '.replacing';
end;

// True when this machine had the service before this run: it is registered, or a replacement
// of its registration was begun and not finished.
function WasInstalled(const Name: String): Boolean;
begin
  Result := ServiceExists(Name) or FileExists(ReplacingFile(Name));
end;

// (Re)registers a service so its command line points at ConfPath. Service
// registration lives here instead of [Run] because [Run] cannot check exit
// codes. Any failure aborts the install with a message.
// - An existing registration (an upgrade, possibly still pointing at the old
//   server.json) is removed first. A missing service is not an error: the
//   uninstall is skipped. After removing it we wait up to 30 seconds for the
//   service to disappear, since a service with open handles (for example
//   services.msc) is only marked for deletion.
// - Registration is retried 5 times, 2 seconds apart, because it fails while
//   the old service is still marked for deletion (ERROR_SERVICE_MARKED_FOR_
//   DELETE, 1072; the binary reports that as a non-zero exit code, not 1072).
procedure RegisterService(const Name, Exe, ConfPath: String);
var
  ResultCode, I: Integer;
  Registered: Boolean;
begin
  if ServiceExists(Name) then
  begin
    // Before the old registration goes, so a replacement that stops half way is still an upgrade next time.
    // Checked: without the marker a replacement that stops half way would look like a first install.
    if not SaveStringToFile(ReplacingFile(Name), 'replacing', False) then
      RaiseException('Could not record that the ' + Name + ' service is being replaced (' + ReplacingFile(Name) + '), so the existing service was left as it is.');
    if not Exec(Exe, '--uninstall-service', '', SW_HIDE, ewWaitUntilTerminated, ResultCode)
       or (ResultCode <> 0) then
      RaiseException('Could not remove the existing ' + Name + ' service (exit code ' + IntToStr(ResultCode) + ').');
    for I := 1 to 30 do
    begin
      if not ServiceExists(Name) then
        Break;
      Sleep(1000);
    end;
    if ServiceExists(Name) then
      RaiseException('The old ' + Name + ' service is still marked for deletion. Close services.msc and run the installer again.');
  end;

  Registered := False;
  for I := 1 to 5 do
  begin
    if Exec(Exe, '--install-service --config "' + ConfPath + '"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode)
       and (ResultCode = 0) then
    begin
      Registered := True;
      Break;
    end;
    Sleep(2000);
  end;
  if not Registered then
    RaiseException('Could not register the ' + Name + ' service (exit code ' + IntToStr(ResultCode) + ').');
  // The replacement is complete. A failure above leaves the marker for the run that finishes it.
  DeleteFile(ReplacingFile(Name));
end;

// Appends a failure to the text shown at the end and returned as exit code 10.
procedure AddProblem(const Text: String);
begin
  if RegistrationError <> '' then
    RegistrationError := RegistrationError + #13#10;
  RegistrationError := RegistrationError + Text;
end;

// Runs a program and raises an exception naming What when it cannot start or
// exits non-zero. The command line is deliberately not in the message: it can
// hold the enrollment token.
procedure RunChecked(const Exe, Params, What: String);
var
  ResultCode: Integer;
begin
  if not Exec(Exe, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    RaiseException('Could not ' + What + ': ' + Exe + ' did not start (' + SysErrorMessage(ResultCode) + ').');
  if ResultCode <> 0 then
    RaiseException('Could not ' + What + ' (exit code ' + IntToStr(ResultCode) + ').');
end;

// The config file the service of this installer reads.
function ConfigPath(): String;
begin
  if InstallsServer then
    Result := ExpandConstant('{commonappdata}\TheWatcher\TheWatcherServer.conf')
  else
    Result := ExpandConstant('{commonappdata}\TheWatcher\TheWatcherAgent.conf');
end;

// Windows restarts the service when it exits with a failure: the server and
// agent exit non-zero on a startup or fatal runtime error. Registration creates
// the service afresh, so this is applied on every install and upgrade.
// failureflag makes a non-zero exit code count as a failure.
procedure SetRestartOnFailure(const Name: String);
begin
  RunChecked(ExpandConstant('{sys}\sc.exe'),
             'failure ' + Name + ' reset= 86400 actions= restart/5000/restart/5000/restart/30000',
             'set the recovery actions of the ' + Name + ' service');
  RunChecked(ExpandConstant('{sys}\sc.exe'), 'failureflag ' + Name + ' 1',
             'set the failure flag of the ' + Name + ' service');
end;

// Opens the agent ports for the server program on the Domain and Private
// profiles only: a Public network (an airport, a cafe) is never trusted with
// the monitoring ports. The rule is tied to the executable so it opens nothing
// for any other program. Any rule of that name is removed first, so repeating
// this never leaves two. netsh is language independent.
procedure OpenFirewall(const Exe: String);
var
  ResultCode: Integer;
  Netsh: String;
begin
  Netsh := ExpandConstant('{sys}\netsh.exe');
  Exec(Netsh, 'advfirewall firewall delete rule name="{#FirewallRuleName}"', '', SW_HIDE,
       ewWaitUntilTerminated, ResultCode);
  try
    RunChecked(Netsh,
               'advfirewall firewall add rule name="{#FirewallRuleName}" dir=in action=allow protocol=TCP ' +
               'localport=5555,5556 profile=domain,private program="' + Exe + '"',
               'open TCP 5555 and 5556 in the Windows firewall');
  except
    RaiseException(GetExceptionMessage() + ' Add an inbound rule for ' + Exe + ' on TCP 5555 and 5556 yourself.');
  end;
end;

// Quotes one command-line argument so the program receives exactly Value:
// wrapped in double quotes, a double quote written as \", and the backslashes in
// front of a double quote (or of the closing quote) doubled. That is what
// CommandLineToArgvW and the MSVC runtime read back. Without it a token that ends
// in a backslash would swallow the closing quote and arrive changed.
function QuoteArgument(const Value: String): String;
var
  I, Backslashes: Integer;
  C: Char;
begin
  Result := '"';
  Backslashes := 0;
  for I := 1 to Length(Value) do
  begin
    C := Value[I];
    if C = '\' then
      Backslashes := Backslashes + 1
    else
    begin
      if C = '"' then
        Result := Result + StringOfChar('\', Backslashes * 2 + 1)
      else
        Result := Result + StringOfChar('\', Backslashes);
      Result := Result + C;
      Backslashes := 0;
    end;
  end;
  Result := Result + StringOfChar('\', Backslashes * 2) + '"';
end;

// Why a server address cannot be used, or ''. A host name or address never holds
// a space, a control character or a quotation mark, and the agent refuses them.
function HostProblem(const Value: String): String;
var
  I: Integer;
begin
  Result := '';
  for I := 1 to Length(Value) do
    if (Ord(Value[I]) <= 32) or (Value[I] = '"') then
    begin
      Result := 'The server address must not contain spaces, control characters or quotation marks.';
      Exit;
    end;
end;

// Why an enrollment token cannot be used, or ''. The server accepts any single
// line, spaces and quotation marks included, and QuoteArgument passes them on, so
// a line break (which would start a new KEY=VALUE line in the config) or another
// control character is refused. So is any character outside ASCII: the agent reads
// its command line through the process code page, which replaces a character it
// cannot represent (with '?', for example), and the agent would then store a token
// that is not the one the server holds.
function TokenProblem(const Value: String): String;
var
  I: Integer;
begin
  Result := '';
  for I := 1 to Length(Value) do
  begin
    if (Ord(Value[I]) < 32) or (Ord(Value[I]) = 127) then
    begin
      Result := 'The enrollment token must not contain line breaks or other control characters.';
      Exit;
    end;
    if Ord(Value[I]) > 127 then
    begin
      Result := 'The enrollment token may contain only ASCII characters: other characters can change on the way to the agent.';
      Exit;
    end;
  end;
end;

function AgentSettingsProblem(): String;
begin
  Result := HostProblem(AgentHost);
  if Result = '' then
    Result := TokenProblem(AgentToken);
end;

// Server: create the config, register the service with its recovery actions.
// Where --init-config writes the built-in admin's first password, beside the
// config (ADR-0016). The server deletes it once the password is changed.
function InitialPasswordPath(): String;
begin
  Result := ExpandConstant('{commonappdata}\TheWatcher\initial-admin-password.txt');
end;

// The password in the first-password file, or '' when there is none.
function ReadInitialPassword(): String;
var
  Text: AnsiString;
begin
  Result := '';
  if FileExists(InitialPasswordPath()) then
    if LoadStringFromFile(InitialPasswordPath(), Text) then
      Result := Trim(String(Text));
end;

// The config comes first, so the service never starts on a missing one and
// generates a config without a token or with the API on every interface.
// --init-config never changes an existing config, so an upgrade keeps it.
// A new config also gets the built-in admin's first password beside it, unless
// its database exists; PasswordPage shows it. A file left by an earlier install
// is replaced only when --init-config writes a new password, so the password
// is compared before and after rather than trusted because the file exists.
procedure SetUpServer();
var
  Exe, Conf, PreviousPassword, CurrentPassword: String;
begin
  Exe := ExpandConstant('{app}\server\TheWatcherServer.exe');
  Conf := ConfigPath();
  ServerConfigCreatedNow := not FileExists(Conf);
  PreviousPassword := ReadInitialPassword();
  RunChecked(Exe, '--init-config --config ' + QuoteArgument(Conf), 'create the server config');
  CurrentPassword := ReadInitialPassword();
  if (CurrentPassword <> '') and (CurrentPassword <> PreviousPassword) then
  begin
    InitialPassword := CurrentPassword;
    Log('The first password of the built-in admin thewatcher was written to ' + InitialPasswordPath());
  end;
  RegisterService('TheWatcherServer', Exe, Conf);
  SetRestartOnFailure('TheWatcherServer');
end;

// Agent: create the config from the address and token, register the service
// with its recovery actions. Without an address, and without a config from an
// earlier install, there is nothing to connect to: the service is registered
// with a manual start type. Left automatic, the next boot would start an agent
// that creates a default config pointing at 127.0.0.1.
procedure SetUpAgent();
var
  Exe, Conf, Args, Problem: String;
begin
  Exe := ExpandConstant('{app}\agent\TheWatcherAgent.exe');
  Conf := ConfigPath();

  AgentConfigCreatedNow := False;
  if FileExists(Conf) then
  begin
    // An upgrade keeps the config: it holds the agent's identity and the server key it pinned.
    // Say so when an address was given, or a silent /SERVER= that changed nothing looks like it worked.
    if AgentHost <> '' then
      PostInstallNote := 'The existing agent config was kept, so /SERVER= and the enrollment token were not applied.' + #13#10 +
                         'To change the server, edit THEWATCHER_SERVER, SERVER_ADDRESS and ENROLLMENT_ADDRESS in ' + Conf + ' (the last two win over THEWATCHER_SERVER) and delete its SERVER_PUBLIC_KEY and SERVER_PUBLIC_KEY_FINGERPRINT lines (the agent pinned the old server''s key and would refuse the new one), or delete that file and run the installer again (the agent then enrolls as a new agent).';
  end
  else if AgentHost <> '' then
  begin
    // Only a config that is being created uses the address and the token, so an upgrade of an
    // agent that already has one is not stopped by an environment variable it does not use.
    Problem := AgentSettingsProblem();
    if Problem <> '' then
      RaiseException(Problem);
    Args := '--init-config --config ' + QuoteArgument(Conf) + ' --server-host ' + QuoteArgument(AgentHost);
    if AgentToken <> '' then
      Args := Args + ' --enrollment-token ' + QuoteArgument(AgentToken);
    RunChecked(Exe, Args, 'create the agent config');
    AgentConfigCreatedNow := True;
    // The server refuses every new agent without its tenant's token (ADR-0021): say why this
    // one will never appear as pending.
    if AgentToken = '' then
      PostInstallNote := 'No enrollment token was given, so this agent cannot enroll.' + #13#10 +
                         'Add ENROLLMENT_TOKEN=YOUR_TOKEN, the enrollment token of the agent''s tenant (its admins see it on the dashboard''s Agents page), to ' + Conf + ' and restart the TheWatcherAgent service.';
  end;

  RegisterService('TheWatcherAgent', Exe, Conf);
  SetRestartOnFailure('TheWatcherAgent');

  AgentNeedsConfig := not FileExists(Conf);
  if AgentNeedsConfig then
  begin
    RunChecked(ExpandConstant('{sys}\sc.exe'), 'config TheWatcherAgent start= demand',
               'set the agent service to start manually');
    PostInstallNote := 'The agent service is installed but not started, because no server address was given.' + #13#10 +
                       'To finish, run the installer again with /SERVER=YOUR_SERVER and the ENROLLMENT_TOKEN environment variable set to the enrollment token of the agent''s tenant (its admins see it on the dashboard''s Agents page), or run as Administrator:' + #13#10 +
                       '"' + Exe + '" --init-config --config "' + Conf + '" --server-host YOUR_SERVER --enrollment-token YOUR_TOKEN' + #13#10 +
                       'sc.exe config TheWatcherAgent start= auto' + #13#10 +
                       'sc.exe start TheWatcherAgent';
  end;
end;

function DashboardExists(): Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\dashboard\index.html'));
end;

// SEC-45: run icacls and abort the install when it fails.
procedure RunIcacls(const Params: String);
var
  ResultCode: Integer;
begin
  if not Exec(ExpandConstant('{sys}\icacls.exe'), Params, '', SW_HIDE,
              ewWaitUntilTerminated, ResultCode) then
    RaiseException('Could not start icacls.exe: ' + SysErrorMessage(ResultCode));
  if ResultCode <> 0 then
    RaiseException(Format('icacls.exe %s failed with exit code %d', [Params, ResultCode]));
end;

function DirHasEntries(const Dir: String): Boolean;
var
  FindRec: TFindRec;
begin
  Result := False;
  if FindFirst(AddBackslash(Dir) + '*', FindRec) then
  begin
    try
      repeat
        Result := (FindRec.Name <> '.') and (FindRec.Name <> '..');
      until Result or not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

// Older installers registered the server service with server.json. The server
// wrote a KEY=VALUE file there (the same format as TheWatcherServer.conf), so
// on upgrade the file is COPIED to TheWatcherServer.conf. If that were not
// done the service would start on a missing .conf and load_or_create would
// generate a new CURVE keypair, breaking every enrolled agent.
// - An existing TheWatcherServer.conf is never overwritten.
// - server.json is left in place as a backup.
// - A server.json without both CURVE keys as KEY=VALUE lines (for example one
//   hand-written as JSON, or one with an empty SERVER_PUBLIC_KEY) is not
//   converted; see the upgrade notes in docs/installation.md.
// Pre-flight check, run before anything is stopped or changed. Returns an
// error message when a legacy server.json exists, there is no
// TheWatcherServer.conf yet, and server.json cannot be converted. Carrying on
// would register the server without its keypair: it would generate a new one,
// or run without CURVE, and every enrolled agent would have to be re-enrolled.
// Returns '' when the upgrade can proceed.
function CheckLegacyServerConfig(): String;
var
  Dir, OldConf, NewConf, Problem: String;
begin
  Result := '';
  Dir := ExpandConstant('{commonappdata}\TheWatcher');
  OldConf := AddBackslash(Dir) + 'server.json';
  NewConf := AddBackslash(Dir) + 'TheWatcherServer.conf';
  if FileExists(NewConf) or not FileExists(OldConf) then
    Exit;
  try
    Problem := ServerKeyProblem(OldConf);
    if Problem <> '' then
      Result := OldConf + ' cannot be migrated automatically: ' + Problem + '. ' +
                'Copy its settings, including SERVER_PUBLIC_KEY and SERVER_SECRET_KEY, into ' + NewConf +
                ' and run the installer again. Nothing has been changed.';
  except
    Result := GetExceptionMessage() + ' Nothing has been changed.';
  end;
end;

procedure MigrateServerConfig(const Dir: String);
var
  OldConf, NewConf, Problem: String;
begin
  OldConf := AddBackslash(Dir) + 'server.json';
  NewConf := AddBackslash(Dir) + 'TheWatcherServer.conf';
  if FileExists(NewConf) or not FileExists(OldConf) then
    Exit;
  // CheckLegacyServerConfig already refused a server.json that cannot be
  // converted; check again in case the file changed since.
  Problem := ServerKeyProblem(OldConf);
  if Problem <> '' then
    RaiseException(OldConf + ' was not migrated: ' + Problem);
  // NewConf did not exist above and the services are stopped, so whatever is
  // there after a failed or short copy (for example a full disk) is ours. It
  // is removed: left in place, the next run would skip the migration and the
  // server would start on a config without its keypair.
  if not FileCopy(OldConf, NewConf, True) then
  begin
    DeleteFile(NewConf);
    RaiseException('Could not copy ' + OldConf + ' to ' + NewConf);
  end;
  try
    Problem := ServerKeyProblem(NewConf);
  except
    Problem := GetExceptionMessage();
  end;
  if Problem <> '' then
  begin
    DeleteFile(NewConf);
    RaiseException('The copy of ' + OldConf + ' is incomplete (' + Problem + '); ' + NewConf + ' was removed');
  end;
end;

// SEC-45: restrict the config directory to Administrators (*S-1-5-32-544)
// and SYSTEM (*S-1-5-18).
// - /inheritance:r drops ACEs inherited from ProgramData.
// - /remove:g drops explicit grants that /grant:r does not replace. Installers
//   before 0.8.0 granted Users (S-1-5-32-545) modify; Authenticated Users
//   (S-1-5-11) and Everyone (S-1-1-0) are removed for the same reason.
// - Existing files and subfolders (upgrades) are reset so that they only
//   inherit the restricted ACL from the directory.
// The resulting ACLs are then checked in SDDL form, which does not depend on
// the Windows display language.
procedure SecureConfigDir();
var
  Dir, SddlFile, Sddl: String;
  Raw: AnsiString;
begin
  Dir := ExpandConstant('{commonappdata}\TheWatcher');
  if not ForceDirectories(Dir) then
    RaiseException('Could not create ' + Dir);
  RunIcacls('"' + Dir + '" /inheritance:r /remove:g *S-1-5-32-545 *S-1-5-11 *S-1-1-0 ' +
            '/grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F');
  if DirHasEntries(Dir) then
    RunIcacls('"' + AddBackslash(Dir) + '*" /reset /T /C');

  SddlFile := ExpandConstant('{tmp}\thewatcher-acl.txt');
  RunIcacls('"' + Dir + '" /save "' + SddlFile + '" /T /C');
  if not LoadStringFromFile(SddlFile, Raw) then
    RaiseException('Could not read the saved ACL of ' + Dir);
  // icacls /save writes UTF-16; drop the NUL bytes before searching.
  Sddl := String(Raw);
  StringChangeEx(Sddl, #0, '', True);
  // SDDL trustee aliases: BU = Users, AU = Authenticated Users, WD = Everyone.
  if (Pos(';BU)', Sddl) > 0) or (Pos(';AU)', Sddl) > 0) or (Pos(';WD)', Sddl) > 0) then
    RaiseException('The ACL of ' + Dir + ' still grants access to non-administrators');

  // After the ACL reset so the copied file inherits the restricted ACL. Only
  // the server installer touches the server's config.
  if InstallsServer then
    MigrateServerConfig(Dir);
end;

// An unfinished step is remembered in a file in the config directory (only SYSTEM and the
// administrators can write there), so the next installer run finishes it. Without it, a
// failure after the service was registered looks like an upgrade next time, and an upgrade
// leaves a stopped service stopped and does not open the firewall again, so a run could
// report success while the work was never done. The file is removed when the step succeeds.
// A step an administrator undid after a completed install has no file and stays undone.
function PendingFile(const What: String): String;
begin
  Result := ExpandConstant('{commonappdata}\TheWatcher\') + What + '.pending';
end;

procedure SetPending(const What: String; Pending: Boolean);
begin
  if Pending then
    SaveStringToFile(PendingFile(What), 'pending', False)
  else
    DeleteFile(PendingFile(What));
end;

// Steps that must not fail silently run here, before any file is touched:
// Inno Setup catches exceptions raised from [Dirs] AfterInstall and from
// CurStepChanged and carries on, but a non-empty result from PrepareToInstall
// aborts the install cleanly. Order: check that a legacy server config can be
// migrated (before anything is stopped, so a refusal leaves the running
// install untouched), stop the services, create and lock down the config
// directory, migrate the legacy server config. Migration must complete before
// the service is registered, otherwise the server could start on a missing
// TheWatcherServer.conf and generate a new CURVE keypair, which breaks every
// enrolled agent.
// The services stopped here are started again in every outcome:
// - a later step here fails: no file has been replaced and the old
//   registrations still point at the old configs, so they are started here;
// - the file copy fails or is cancelled: DeinitializeSetup starts them;
// - the install finishes: RegisterAll starts them on the new registrations.
// Each installer handles only its own service (InstallsServer / InstallsAgent);
// the *WasRunning flag of the other stays False, so every restart below is a
// no-op for it.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ServerOwed, AgentOwed: Boolean;
begin
  AgentWasRunning := False;
  ServerWasRunning := False;
  // A service that is already registered, or whose replacement an earlier run began and did not
  // finish, makes this an upgrade: it keeps what the administrator set up and only restarts what
  // was running. A first install starts the service once it is set up.
  ServerExisted := False;
  AgentExisted := False;
  if InstallsServer then
    ServerExisted := WasInstalled('TheWatcherServer');
  if InstallsAgent then
    AgentExisted := WasInstalled('TheWatcherAgent');
  Result := '';
  if InstallsServer then
    Result := CheckLegacyServerConfig();
  if (Result = '') and InstallsAgent then
    Result := StopServiceIfPresent('TheWatcherAgent', AgentWasRunning);
  if (Result = '') and InstallsServer then
    Result := StopServiceIfPresent('TheWatcherServer', ServerWasRunning);
  if Result = '' then
  begin
    try
      SecureConfigDir();
    except
      Result := 'Could not prepare the configuration directory: ' + GetExceptionMessage();
    end;
  end;
  // A service that was running is owed a start from here on. Written now, before the old registration is
  // removed, and not when the start fails: a setup that is cut off in between (a power cut, a killed
  // process) leaves a registered or missing service that is not running, which the next run could not tell
  // from one the administrator had stopped. Cleared when the service has been started again.
  if Result = '' then
  begin
    if ServerWasRunning then
    begin
      if not SaveStringToFile(PendingFile('TheWatcherServer'), 'pending', False) then
        Result := 'Could not record that TheWatcherServer has to be started again after the upgrade.';
    end;
  end;
  if Result = '' then
  begin
    if AgentWasRunning then
    begin
      if not SaveStringToFile(PendingFile('TheWatcherAgent'), 'pending', False) then
        Result := 'Could not record that TheWatcherAgent has to be started again after the upgrade.';
    end;
  end;
  // The server first, so the agent finds it when it reconnects. The flags are
  // cleared so DeinitializeSetup does not try again.
  if Result <> '' then
  begin
    ServerOwed := ServerWasRunning;
    AgentOwed := AgentWasRunning;
    Result := Result + RestartStoppedService('TheWatcherServer', ServerWasRunning) +
              RestartStoppedService('TheWatcherAgent', AgentWasRunning);
    // A start recorded above is not owed once the service is running again. Each installer handles one
    // component, so this is a safeguard for a step added after the records are written: it is cleared
    // before the flags are reset, since DeinitializeSetup would not do it for us.
    if ServerOwed and ServiceIsRunning('TheWatcherServer') then
      SetPending('TheWatcherServer', False);
    if AgentOwed and ServiceIsRunning('TheWatcherAgent') then
      SetPending('TheWatcherAgent', False);
    ServerWasRunning := False;
    AgentWasRunning := False;
  end;
end;

// The commands that finish a service whose setup stopped after it was registered. The start
// comes last and is said to need the config: a service started without one writes its own,
// with the API on every interface.
function RecoveryCommands(const Name, Conf: String): String;
begin
  Result := 'sc.exe failure ' + Name + ' reset= 86400 actions= restart/5000/restart/5000/restart/30000' + #13#10 +
            'sc.exe failureflag ' + Name + ' 1' + #13#10 +
            'Then, once ' + Conf + ' exists, start the service:' + #13#10 +
            'sc.exe start ' + Name + #13#10 +
            'When it runs, remove the reminder that would start it again at the next install:' + #13#10 +
            'del "' + PendingFile(Name) + '"';
end;

procedure AddStartError(const Name: String);
begin
  if StartError <> '' then
    StartError := StartError + ', ';
  StartError := StartError + Name;
end;

// Shows registration and start failures (SuppressibleMsgBox, so silent installs
// log them) and keeps the text for the finished page.
procedure ReportPostInstallProblems();
var
  Msg: String;
begin
  Msg := '';
  if RegistrationError <> '' then
  begin
    Msg := 'The files were installed but setting up the service did not finish:' + #13#10 + RegistrationError + #13#10#13#10 +
           'Fix the problem, then run as Administrator:';
    // --install-service registers a service and nothing else. When setup stopped before the
    // config was made (a refused token, a failed --init-config), registering alone would leave
    // a service with no config, so that step is advised first.
    if InstallsServer then
    begin
      if not FileExists(ExpandConstant('{commonappdata}\TheWatcher\TheWatcherServer.conf')) then
        Msg := Msg + #13#10 +
               ExpandConstant('"{app}\server\TheWatcherServer.exe" --init-config --config "{commonappdata}\TheWatcher\TheWatcherServer.conf"');
      // --install-service refuses a service that exists, so it is only advised for one that does not.
      if not ServiceExists('TheWatcherServer') then
        Msg := Msg + #13#10 +
               ExpandConstant('"{app}\server\TheWatcherServer.exe" --install-service --config "{commonappdata}\TheWatcher\TheWatcherServer.conf"');
      Msg := Msg + #13#10 + RecoveryCommands('TheWatcherServer', ExpandConstant('{commonappdata}\TheWatcher\TheWatcherServer.conf'));
    end;
    if InstallsAgent then
    begin
      if not FileExists(ExpandConstant('{commonappdata}\TheWatcher\TheWatcherAgent.conf')) then
        Msg := Msg + #13#10 +
               ExpandConstant('"{app}\agent\TheWatcherAgent.exe" --init-config --config "{commonappdata}\TheWatcher\TheWatcherAgent.conf" --server-host YOUR_SERVER --enrollment-token YOUR_TOKEN');
      if not ServiceExists('TheWatcherAgent') then
        Msg := Msg + #13#10 +
               ExpandConstant('"{app}\agent\TheWatcherAgent.exe" --install-service --config "{commonappdata}\TheWatcher\TheWatcherAgent.conf"');
      Msg := Msg + #13#10 + RecoveryCommands('TheWatcherAgent', ExpandConstant('{commonappdata}\TheWatcher\TheWatcherAgent.conf'));
    end;
  end;
  if StartError <> '' then
  begin
    if Msg <> '' then
      Msg := Msg + #13#10#13#10;
    // #13#10 stays at the end of the line: the preprocessor reads a line that
    // starts with "#" as a directive ("Unknown preprocessor directive").
    Msg := Msg + 'These services could not be started: ' + StartError + '.' + #13#10 +
           'Check the service log and the Windows event log, then start them with: sc.exe start <name>' + #13#10 +
           'Once a service runs, remove its reminder, or the installer starts it again after you stop it:' + #13#10 +
           ExpandConstant('del "{commonappdata}\TheWatcher\<name>.pending"');
  end;
  if Msg <> '' then
  begin
    PostInstallFailureText := Msg;
    SuppressibleMsgBox(Msg, mbError, MB_OK, IDOK);
  end;
end;

// Setting the service up needs the installed executables, so it runs after the
// files are copied (ssPostInstall) and cannot abort the install. Per service:
// create the config, register the service, and then start it when
//   - it was running before the upgrade (it comes back on the new registration),
//   - this is a first install, or
//   - this install created its config (an agent set up later with /SERVER=).
// A service the administrator stopped before an upgrade stays stopped. Failures
// are recorded, reported and returned as the setup exit code.
procedure RegisterAll();
var
  ServerRegistered, AgentRegistered, ServerWantsStart, AgentWantsStart: Boolean;
begin
  ServerRegistered := False;
  AgentRegistered := False;
  if InstallsServer then
  begin
    ServerWantsStart := ServerWasRunning or (not ServerExisted) or FileExists(PendingFile('TheWatcherServer'));
    try
      SetUpServer();
      ServerRegistered := True;
    except
      AddProblem(GetExceptionMessage());
    end;
    ServerWantsStart := ServerWantsStart or ServerConfigCreatedNow;
    // A start that cannot happen yet is remembered, so the next run still starts the service
    // although it is then registered and not running, which an upgrade leaves alone.
    if ServerWantsStart and (not ServerRegistered) then
      SetPending('TheWatcherServer', True);
    // A first install whose setup stopped after the service was registered is an upgrade next
    // time, which never opens the firewall: remember that the rule is still owed.
    if (not ServerRegistered) and (not ServerExisted) then
      SetPending('TheWatcherFirewall', True);
    // First install only: an administrator who removed or narrowed the rule keeps their
    // choice on an upgrade. A rule that failed to be made is retried until it exists. A
    // failure here does not stop the service from starting; it is reported with the other
    // problems.
    if ServerRegistered then
      if (not ServerExisted) or FileExists(PendingFile('TheWatcherFirewall')) then
      begin
        SetPending('TheWatcherFirewall', True);
        try
          OpenFirewall(ExpandConstant('{app}\server\TheWatcherServer.exe'));
          SetPending('TheWatcherFirewall', False);
        except
          AddProblem(GetExceptionMessage());
        end;
      end;
  end;
  if InstallsAgent then
  begin
    AgentWantsStart := AgentWasRunning or (not AgentExisted) or FileExists(PendingFile('TheWatcherAgent'));
    try
      SetUpAgent();
      AgentRegistered := True;
    except
      AddProblem(GetExceptionMessage());
    end;
    AgentWantsStart := AgentWantsStart or AgentConfigCreatedNow;
    if AgentWantsStart and (not AgentRegistered) then
      SetPending('TheWatcherAgent', True);
  end;

  // The server first, so the agent finds it when it reconnects. A service that
  // could not be set up is not started: the problems reported below cover it.
  if ServerRegistered and ServerWantsStart then
  begin
    if StartServiceAgain('TheWatcherServer') then
      SetPending('TheWatcherServer', False)
    else
    begin
      SetPending('TheWatcherServer', True);
      AddStartError('TheWatcherServer');
    end;
  end;
  if AgentRegistered and (not AgentNeedsConfig) and AgentWantsStart then
  begin
    if StartServiceAgain('TheWatcherAgent') then
      SetPending('TheWatcherAgent', False)
    else
    begin
      SetPending('TheWatcherAgent', True);
      AddStartError('TheWatcherAgent');
    end;
  end;

  if PostInstallNote <> '' then
    Log(PostInstallNote);
  ReportPostInstallProblems();
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    PostInstallReached := True;
    RegisterAll();
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if InstallsServer then
    if CurPageID = PasswordPage.ID then
    begin
      PasswordEdit.Text := InitialPassword;
      // Selected and focused, so Ctrl+C copies it straight away.
      WizardForm.ActiveControl := PasswordEdit;
      PasswordEdit.SelectAll;
    end;
  if CurPageID = wpFinished then
  begin
    if PostInstallFailureText <> '' then
      WizardForm.FinishedLabel.Caption := PostInstallFailureText
    else if PostInstallNote <> '' then
      WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 + PostInstallNote;
  end;
end;

// The page after installing that shows the built-in admin's first password
// (ADR-0016), in large type and selected, so it cannot be missed in the
// install's other messages. Skipped (ShouldSkipPage) unless this install's
// --init-config wrote a new one. A silent install shows no pages: the password
// is then in the file the page names.
procedure CreatePasswordPage();
var
  Intro, Note: TNewStaticText;
begin
  PasswordPage := CreateCustomPage(wpInstalling, 'Your dashboard password',
    'Copy this password now: you need it to sign in to the dashboard for the first time.');

  Intro := TNewStaticText.Create(PasswordPage);
  Intro.Parent := PasswordPage.Surface;
  Intro.Top := 0;
  Intro.Width := PasswordPage.SurfaceWidth;
  Intro.WordWrap := True;
  Intro.Caption := 'Sign in to the TheWatcher dashboard as the user thewatcher, with this password:';

  PasswordEdit := TNewEdit.Create(PasswordPage);
  PasswordEdit.Parent := PasswordPage.Surface;
  PasswordEdit.ReadOnly := True;
  PasswordEdit.Font.Name := 'Consolas';
  PasswordEdit.Font.Size := 16;
  PasswordEdit.Font.Style := [fsBold];
  PasswordEdit.Top := Intro.Top + Intro.Height + ScaleY(12);
  PasswordEdit.Width := PasswordPage.SurfaceWidth;
  PasswordEdit.Height := ScaleY(34);

  Note := TNewStaticText.Create(PasswordPage);
  Note.Parent := PasswordPage.Surface;
  Note.Top := PasswordEdit.Top + PasswordEdit.Height + ScaleY(16);
  Note.Width := PasswordPage.SurfaceWidth;
  Note.WordWrap := True;
  Note.Caption := 'The first sign-in asks you to choose a new password. Until then this one is also kept in ' +
    InitialPasswordPath() + ', which only administrators can read. The server deletes that file once the ' +
    'password is changed.';
end;

// The agent is told where the server is: from /SERVER= and the ENROLLMENT_TOKEN
// environment variable (a silent install, or prefilled here) or from this page.
// Only the agent installer has the page. The token is deliberately not a switch:
// Setup writes its whole command line to the log when /LOG= is used, and that
// would put the token in a file. The environment is not logged.
procedure InitializeWizard();
begin
  AgentHost := Trim(ExpandConstant('{param:SERVER|}'));
  AgentToken := Trim(GetEnv('ENROLLMENT_TOKEN'));
  if InstallsServer then
    CreatePasswordPage();
  if InstallsAgent then
  begin
    AgentPage := CreateInputQueryPage(wpSelectDir, 'Server connection', 'Where is the TheWatcher server?',
      'Enter the host name or IP address of the TheWatcher server this agent reports to, and the enrollment ' +
      'token of the tenant it joins: its admins see it on the dashboard''s Agents page. ' +
      'The agent uses TCP ports 5555 and 5556 on the server. Leave the address empty to set the agent up later: ' +
      'the service is then installed but not started.');
    AgentPage.Add('Server host name or IP address:', False);
    AgentPage.Add('Enrollment token:', False);
    AgentPage.Values[0] := AgentHost;
    AgentPage.Values[1] := AgentToken;
  end;
end;

// An agent that already has a config (an upgrade) is not asked again: the config
// is never overwritten, so the answers would be ignored. The server's password
// page is shown only when this install wrote a new first password.
function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if InstallsAgent then
    if PageID = AgentPage.ID then
      Result := FileExists(ConfigPath());
  if InstallsServer then
    if PageID = PasswordPage.ID then
      Result := InitialPassword = '';
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Problem: String;
begin
  Result := True;
  if InstallsAgent then
    if CurPageID = AgentPage.ID then
    begin
      AgentHost := Trim(AgentPage.Values[0]);
      AgentToken := Trim(AgentPage.Values[1]);
      Problem := AgentSettingsProblem();
      if Problem <> '' then
      begin
        MsgBox(Problem, mbError, MB_OK);
        Result := False;
      end;
    end;
end;

// True when the old combined installer's entry is registered. Both the 64-bit
// and the 32-bit registry views are checked.
function LegacyCombinedInstallExists(): Boolean;
var
  Key: String;
begin
  Key := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\' + LegacyAppId + '_is1';
  Result := RegKeyExists(HKLM64, Key) or RegKeyExists(HKLM32, Key);
end;

// Setup appends to the uninstall log of an install with the same identity, and
// neither new installer reuses the old one, so an old combined install would
// stay beside the new ones and all of them would manage the same services and
// files. Refusing to run is safer than guessing. Uninstalling the old one
// removes its services; the configuration under ProgramData is kept.
function InitializeSetup(): Boolean;
begin
  Result := not LegacyCombinedInstallExists();
  if not Result then
    SuppressibleMsgBox('An older TheWatcher installation that contains both the server and the agent is installed. ' +
                       'Uninstall it first (Settings > Apps > Installed apps), then run this installer again. ' +
                       'Your configuration in ' + ExpandConstant('{commonappdata}\TheWatcher') + ' is kept. ' +
                       'The services are not running after a reinstall: start them with sc.exe start <name>.',
                       mbError, MB_OK, IDOK);
end;

// Called whenever Setup exits. If the install stopped after PrepareToInstall
// stopped the services but before the files were installed (a file copy
// error, or Cancel), start them again: their registrations were not touched
// and still point at the old configs. There is no wizard page left, so the
// outcome goes to the setup log (/LOG).
procedure DeinitializeSetup();
var
  Note: String;
  ServerOwed, AgentOwed: Boolean;
begin
  if PostInstallReached then
    Exit;
  ServerOwed := ServerWasRunning;
  AgentOwed := AgentWasRunning;
  Note := RestartStoppedService('TheWatcherServer', ServerWasRunning) +
          RestartStoppedService('TheWatcherAgent', AgentWasRunning);
  if Note <> '' then
    Log('The install was aborted after the services were stopped.' + Note);
  // RestartStoppedService returns a message whether or not the start worked, so the services are asked.
  // One that is positively running again on its old registration is owed nothing any more; one that is not,
  // or whose state cannot be told, keeps its reminder, so the next run starts it.
  if ServerOwed and ServiceIsRunning('TheWatcherServer') then
    SetPending('TheWatcherServer', False);
  if AgentOwed and ServiceIsRunning('TheWatcherAgent') then
    SetPending('TheWatcherAgent', False);
end;

// Non-zero when the files were installed but a service could not be
// registered or started again, so silent installs report it.
function GetCustomSetupExitCode(): Integer;
begin
  if (RegistrationError <> '') or (StartError <> '') then
    Result := 10
  else
    Result := 0;
end;
