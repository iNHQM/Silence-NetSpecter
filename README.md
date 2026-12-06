# Silence-NetSpecter

Offline aggregate classic PCAP analysis · Rust 2021 · v1.0.0 · MIT · Silence

## What it does

Frame counts, capture sizes, truncation, backward timestamps, first-to-last duration, frame-size histogram, Ethernet and basic IPv4/IPv6 protocol header counts. Supports up to two VLAN tags.

Read-only input; local dark HTML report; no telemetry or network dependencies. The report uses HTML and CSS only, with a reduced-motion option. Input size limit: 128 MiB. Existing report files are not overwritten.

## Windows x64

Prerequisites: Rust stable with the MSVC target and Visual Studio Build Tools (Desktop development with C++).

Run `build.cmd` in this folder, or use the commands below from a Developer Command Prompt / PowerShell where the build tools are available.

```cmd
cargo build --release --locked
cargo test --locked
```

Run `run.cmd` or execute:

```cmd
target\release\NetSpecter.exe "C:\path\to\input" "report.html"
```

The input is a Classic PCAP capture (not PCAPNG). Without arguments, the CLI asks for the input path. A second positional argument selects the output file. Choose a fresh report filename for each run. C and C++ builds use narrow command-line paths; some non-ASCII Windows paths may require copying the input to an ASCII-only path.

## Scope and limitations

No live capture, endpoint identifiers, ports, payload analysis or remote queries. IPv6 extension chains are not followed; protocol indicators do not validate transport sessions.

Use only files and captures you own or have permission to analyze. This is an independent educational/defensive baseline, not a certified security product. No compiled Windows EXE is bundled. GitHub Actions builds and tests the project on Windows and uploads an artifact when CI succeeds.

## License

MIT — Silence.
