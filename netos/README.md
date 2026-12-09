# ssh-client NetOS personalities

Each sub-package implements the `Netos` interface (`MatchPrompt`, `HasError`,
`CleanShell`, `GetAutoResponses`) so the CLI protocol can drive a
specific vendor's shell. Keys are registered in `netos.go`.

## Support matrix

| Key       | DisplayName | Status          | Verified against                              | Reference                                              |
|-----------|-------------|-----------------|-----------------------------------------------|--------------------------------------------------------|
| `ios-xr`  | IOS-XR      | **Tested**      | Lab IOS-XR devices (pre-existing driver)      | `netos/ios-xr/ios-xr.go`                               |
| `routeros`| RouterOS    | **Tested**      | Pre-existing driver                           | `netos/routeros/`                                      |
| `eos`     | EOS         | **Tested (E2E)**| cEOS 4.35.3F (`local-local-mac-r2-ceos`)      | netmiko `arista/arista.py`                             |
| `srlinux` | SR Linux    | **Tested (E2E)**| SR Linux 24.10.2 (`local-local-mac-r1-srlinux`)| netmiko `nokia/nokia_srl.py`                          |
| `nxos`    | NX-OS       | Untested        | No lab device available                       | netmiko `cisco/cisco_nxos.py` + Cisco NX-OS 9.3(x) docs|
| `sros`    | SR OS       | Untested        | No lab device available                       | netmiko `nokia/nokia_sros.py` + Nokia SR OS docs       |
| `ios-xe`  | IOS-XE      | Untested        | No lab device available                       | netmiko `cisco/cisco_ios.py`                           |
| `junos`   | Junos       | Untested        | No lab device available                       | netmiko `juniper/juniper.py`                           |
| `huawei`  | Huawei VRP  | Untested        | No lab device available                       | netmiko `huawei/huawei.py`                             |
| `ocnos`   | OcNOS       | Untested        | No lab device available                       | netmiko `ipinfusion/ipinfusion_ocnos.py`               |

**"Tested (E2E)"** means a live CLI session was exercised end-to-end through
the collector: SSH connect → `CleanShell` sent → a `show`-class command
returned valid output → prompt re-matched. See `development_docs/` for the
session notes.

**"Untested"** means the driver compiles and the regex/commands are derived
from netmiko's reference driver and vendor documentation, but no physical or
virtual device has been exercised. Expected refinements when first run:

- Exact prompt terminator in odd contexts (rommon, ROM monitor, HA prefixes
  like Huawei's `HRP_M.`).
- Pagination or banner lines that trip `HasError` unexpectedly — the error
  regex set may need trimming.
- Vendor-specific pre-auth banners requiring a `GetAutoResponses` entry
  (currently empty for all untested drivers).

## How to promote from Untested to Tested

1. Stand up a reachable device (or container) with SSH password auth.
2. Register the device in the collector with the matching `net-os` key and
   add a CLI protocol with valid credentials.
3. Run `collector_test_cli` against a representative `show`-class command.
4. Verify:
   - SSH auth succeeds.
   - `CleanShell()` commands return without tripping `HasError`.
   - The command output ends with a prompt that `MatchPrompt` recognizes.
   - Error paths are detected (send one known-bad command and confirm the
     subscription reports an error, not a silent empty result).
5. Move the row in this table to the Tested column and add the device in the
   "Verified against" cell.

## Why empty `CleanShell` is not an option

Most vendors will paginate output by default (`--More--`, `Press any key`).
Without disabling pagination, command output is truncated at one screen and
`MatchPrompt` never fires because the pager prompt is not a login prompt.
When adding a new NetOS driver, always include the vendor's documented
pagination-disable command here.

## Where a refusal is: `ErrorHead` (optional)

A `show` prints data, and a line of it can match an error pattern (a description with "not found").
A caller that runs one passes `CommandOptions.DataAnswer`; the error patterns are then looked for
only in the first `ErrorHeadLines()` lines below the echo of the command, if the driver implements
`ErrorHead`. A driver that does not, `generic` included, has the whole answer read: no generic value
is guessed. Only `ios-xr` implements it (3, lab-verified); add it to a driver once its refusal has
been seen on a real box. The `configurable` driver takes it from its profile (`ErrorHeadLines`).

## A line above the prompt: `PromptContext` (optional)

Some boxes print a line above their prompt: Junos its configuration context (`[edit]`) and, with two
routing engines, `{master:0}`; SR Linux `--{ running }--[  ]--`. The body of an answer
(`CommandOptions.Body`) leaves it out, and the blank line above it, if the driver implements
`PromptContext` and `IsPromptContext` says the line, as a terminal shows it, is one. A box does not
always print it (Junos only in configuration mode), so the driver matches the line, as netmiko does,
instead of counting lines. `junos` and `srlinux` implement it; the `configurable` driver takes it from
its profile (`PromptContexts`).
