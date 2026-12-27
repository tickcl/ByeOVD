# ByeOVD

An embeddable C++20 library for Windows x64 that detects vulnerable and
malicious drivers. It enumerates loaded drivers, hashes their files, matches the
hashes against [LOLDrivers](https://www.loldrivers.io), verifies signatures and
reports the state of the protections relevant to BYOVD (bring your own
vulnerable driver).

It is defensive and read-only. It runs in user mode, needs no elevation, and
never loads, unloads or talks to a driver.

## What it does

- Lists loaded kernel images and resolves their file paths.
- Computes the file SHA256 and SHA1 and the Authenticode SHA256 and SHA1.
- Matches the hashes against an embedded database. File names are not used.
- Verifies embedded and catalog signatures and checks revocation.
- Reports driver signature enforcement, test signing, HVCI and the Microsoft
  vulnerable driver blocklist.
- Applies the policy chosen by the integrator: log (default), callback, or
  terminate the host process.

A check that could not be performed is reported as unknown. It is never reported
as a negative result.

## Using the library

```cmake
add_subdirectory(ByeOVD)
target_link_libraries(host PRIVATE byeovd::byeovd)
```

```cpp
#include <byeovd/byeovd.hpp>

byeovd::ScanOptions options;
options.action = byeovd::Action::callback;
options.on_result = [](const byeovd::Report& report) {
    if (report.verdict == byeovd::Verdict::detected) {
        // decide what the host does
    }
};
const byeovd::Report report = byeovd::scan(options);
```

| Verdict | Meaning |
|---|---|
| `detected` | A driver is in the database, unsigned, untrusted or revoked |
| `no_findings` | Every check of every driver ran and found nothing |
| `inconclusive` | Nothing was found, but at least one check did not run |

| Action | Behavior |
|---|---|
| `log` | Writes findings to `options.log`, or to stderr. Default |
| `callback` | Logs, then calls `on_result` unless the verdict is `no_findings` |
| `terminate` | As `callback`, then ends the process on `detected` |

Termination uses the exit code `0xB7E0D001`. Ending the host on `inconclusive`
is a separate option, `terminate_on_inconclusive`. Ordinary machines are often
inconclusive, so enable it only if that is acceptable.

The system state is returned next to the verdict and does not change it.

Your own entries can be added through `ScanOptions::additional` without
rebuilding the database.

`scan` is a single snapshot. There is no background monitoring.

## Command line demo

```text
usage: byeovd_cli [options] [file ...]
Without files, checks the loaded drivers. With files, checks those.
  --all                list every driver, not only findings
  --json               machine readable report
  --online-revocation  allow network access to check revocation
  --test-sha256 <hex>  treat a file with this SHA256 as vulnerable
  --terminate          end the process on a detection (policy demo)
exit code: 0 no findings, 1 detected, 2 usage, 3 inconclusive
```

The verdict exit codes apply to a driver scan. When files are given, the exit
code is 0.

The images below are rendered from the actual output of the program.

A harmless file of our own, flagged through a test entry:

![Check of an unsigned file that matches a test entry](docs/images/check-test-entry.png)

A signed Windows file:

![Check of ntoskrnl.exe](docs/images/check-signed-file.png)

## Building

Requirements: Windows x64, Visual Studio 2026 with the C++ workload and its
bundled CMake (4.2 or later). Python 3 is needed only to regenerate the database
and to run the generator tests.

```powershell
cmake --preset vs2026
```

```powershell
cmake --build --preset release
```

The demo is written to `build\vs2026\Release\byeovd_cli.exe`. Other compilers
and Visual Studio versions have not been tested.

## Tests

```powershell
cmake --build --preset debug
```

```powershell
ctest --preset debug
```

The configure step downloads Catch2, pinned by commit. To build without tests,
set `BYEOVD_BUILD_TESTS=OFF`.

No vulnerable driver is needed or downloaded. Matching is tested with our own
files and system files whose hashes are added as test entries.

| Area | What is covered |
|---|---|
| Enumeration | Parsing of truncated, empty and malformed module lists |
| Paths | Every kernel path form, and the forms that must be rejected |
| Hashing | A published test vector, an independent Authenticode computation, padding |
| Database | Each hash type, missing hashes, malformed entries, sorted tables |
| Signatures | Embedded, catalog, unsigned and tampered files, revocation status |
| System state | Every flag combination and unreadable values |
| Policy | Verdicts, the three actions, and real termination of a child process |
| Generator | Untrusted input, deterministic output, rejection of unknown data |

Some tests use files of the running Windows installation, such as
`ntoskrnl.exe` and `notepad.exe`. There is no test with a really revoked
certificate; that path is covered by the classification logic only.

![Test run, 57 of 57 passed](docs/images/tests.png)

## Updating the database

```powershell
python tools\generate_db.py
```

The script downloads the LOLDrivers JSON metadata, never driver binaries, and
rewrites `src/generated/loldrivers_db.cpp`. It refuses to write if the data has
an unexpected shape or fewer than 1000 samples. Samples that list only an MD5
are skipped. The committed database records the SHA256 of its source.

## Limitations

What user mode cannot detect:

- Manually mapped drivers, for example those loaded with kdmapper or KDU. They
  do not appear in the module list.
- Drivers that were unloaded before the scan, or loaded after it. A typical
  BYOVD attack can load, use and unload a driver between two scans.
- Lies told by a compromised kernel. Module list and system state come from the
  system being checked.
- A difference between the file on disk and the image in memory.
- Vulnerable drivers that LOLDrivers does not list.

How the checks work, and where that matters:

- The module list comes from `NtQuerySystemInformation`, whose module layout is
  not documented. `EnumDeviceDrivers` returns no addresses without
  `SeDebugPrivilege` on Windows 11 24H2, so it cannot be used unelevated.
- Signatures are judged by the user mode Authenticode policy, not by the rules
  the kernel applies. A root certificate added to the machine makes its
  signatures trusted. Only the primary signature is checked.
- Revocation is answered from the local cache unless online checking is enabled,
  so it is often unknown for some drivers.
- Crash dump drivers (`dump_*.sys`) have no file on disk and are always unknown.
- Paths are reported in the system ANSI code page. A path with other characters
  is not found and is reported as unknown.
- Outside HVCI the blocklist state is read from an undocumented registry value.
  It shows configuration, not enforcement.

Tested on Windows 11 build 26300.

## License

MIT, see [LICENSE](LICENSE). The embedded database is derived from LOLDrivers
under the Apache License 2.0, see [NOTICE](NOTICE).
