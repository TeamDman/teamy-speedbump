# Teamy Speedbump

Runaway-process filesystem tripwire ("runaway truck ramp") for Windows workstations.

`teamy-speedbump` places an alphabetically-first hidden canary ramp (`!000-speedbump`, defaulting to 10,000 tiny sacrificial files across 100 buckets) inside protected roots such as `%USERPROFILE%`, and runs an elevated Windows ETW monitor (`Microsoft-Windows-Kernel-File`) that detects destructive file operations (`DeletePath`, `NameDelete`, `RenamePath`, `SetLinkPath`) on the ramp and immediately **suspends** (`NtSuspendProcess`) or **terminates** (`TerminateProcess`) the offending process tree before real dotfiles or user data are reached.

Because `suspend` freezes the process in place without killing it, you can inspect the incident and either resume a false alarm (`incident resume --pid <PID>`) or terminate a confirmed runaway (`incident kill --pid <PID>`).

## Quick Start

```powershell
# 1. Initialize versioned config.json (defaults to %USERPROFILE%, 10,000 files, action = suspend)
teamy-speedbump config init

# 2. Populate the hidden !000-speedbump ramp(s)
teamy-speedbump ensure

# 3. Run the self-contained ramp + suspend/resume/kill sanity test
teamy-speedbump test

# 4. Run the ETW monitor in the foreground (requires Administrator)
teamy-speedbump watch

# 5. Or install as an auto-starting Windows Service (requires Administrator)
teamy-speedbump service install
teamy-speedbump service start
teamy-speedbump service status
```

## Handling an Intercepted Process

```powershell
# Inspect captured runaway incidents (PID, parent PID, executable, triggered path)
teamy-speedbump incident list

# False alarm — resume the frozen process tree
teamy-speedbump incident resume --pid <PID>

# Confirmed runaway — terminate the frozen process tree
teamy-speedbump incident kill --pid <PID>
```

## Configuration & Environment Variables

- `TEAMY_SPEEDBUMP_HOME_DIR` overrides where `config.json` and `incidents.json` are stored.
- `TEAMY_SPEEDBUMP_CACHE_DIR` overrides the cache directory.
- `RUST_LOG` provides a tracing filter when `--log-filter` is omitted.
