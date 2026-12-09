package ssh_client

import (
	"testing"

	ssh_netos "github.com/Arolo-Solutions/ssh-client/netos"
	"github.com/Arolo-Solutions/ssh-client/netos/eos"
	ios_xe "github.com/Arolo-Solutions/ssh-client/netos/ios-xe"
	"github.com/Arolo-Solutions/ssh-client/netos/nxos"
	"github.com/Arolo-Solutions/ssh-client/netos/srlinux"
)

// refused reads an answer as the client does: all of it for a command, its
// first lines below the echo for a data answer (CommandOptions.DataAnswer).
func refused(netos ssh_netos.Netos, answer, command string, data bool) bool {
	lines := 0
	if head, ok := netos.(ssh_netos.ErrorHead); ok && data {
		lines = head.ErrorHeadLines()
	}
	return netos.HasError(answerHead(answer, command, lines))
}

// The answers below were read on real boxes:
// SR Linux 24.10.2, NX-OS 10.5(2) on a n9kv, IOS-XE 17.15.3a, cEOS 4.35.3F.
func TestRefusals_AsTheBoxesWriteThem(t *testing.T) {
	cases := []struct {
		name    string
		netos   ssh_netos.Netos
		command string
		answer  string
		data    bool
		want    bool
	}{
		{"srlinux, an unknown command", srlinux.SrLinux{}, "no-such-command",
			"no-such-command\nParsing error: Unknown token 'no-such-command'. Options are ['!', '!!', '#', '/', 'back']\n", false, true},
		{"srlinux, a bad key", srlinux.SrLinux{}, "set / interface ethernet-bad",
			"set / interface ethernet-bad\nError: Failed to parse value 'ethernet-bad' for key 'name' (node 'interface') - Invalid value \"ethernet-bad\"\n", false, true},
		{"srlinux, a description that quotes an error", srlinux.SrLinux{}, "info interface ethernet-1/1",
			"info interface ethernet-1/1\n    interface ethernet-1/1 {\n        description \"Error: Invalid input on L1\"\n    }\n", true, false},
		{"srlinux, a commit comment that quotes an error", srlinux.SrLinux{}, "info from state /system configuration commit *",
			"info from state /system configuration commit *\n    system {\n        configuration {\n            commit 7 {\n                comment \"Failed to commit on the first try\"\n            }\n        }\n    }\n", true, false},
		{"srlinux, the same description echoed in a command", srlinux.SrLinux{}, "set / interface ethernet-1/3 description \"Error: test\"",
			"set / interface ethernet-1/3 description \"Error: test\"\n", false, false},

		{"nxos, a range refused in a session", nxos.NxOs{}, "interface loopback999",
			"interface loopback999\n                    ^\nInvalid range at '^' marker.\n", false, true},
		{"nxos, an interface format refused", nxos.NxOs{}, "interface loopbackbad",
			"interface loopbackbad\n          ^\nInvalid interface format at '^' marker.\n", false, true},
		{"nxos, an invalid command with its %", nxos.NxOs{}, "no-such-command",
			"no-such-command\n^\n% Invalid command at '^' marker.\n", false, true},
		{"nxos, a description that is no refusal", nxos.NxOs{}, "show running-config interface loopback999",
			"show running-config interface loopback999\ninterface loopback999\n  description TEST-P10-NX-T\n", true, false},
		{"nxos, a description saying not found, read as data", nxos.NxOs{}, "show running-config interface loopback999",
			"show running-config interface loopback999\n\n!Command: show running-config interface loopback999\n!Running configuration last done at: Tue Oct 28 20:51:02 2026\n\ninterface loopback999\n  description peer not found yet\n", true, false},

		{"ios-xe, an invalid input", ios_xe.IosXE{}, "interface Loopbackbad",
			"interface Loopbackbad\n                    ^\n% Invalid input detected at '^' marker.\n", false, true},
		{"ios-xe, a description saying not found, read as data", ios_xe.IosXE{}, "show running-config interface Loopback999",
			"show running-config interface Loopback999\nBuilding configuration...\n\nCurrent configuration : 74 bytes\n!\ninterface Loopback999\n description peer not found yet\nend\n", true, false},

		{"eos, an invalid input", eos.Eos{}, "no-such-command",
			"no-such-command\n% Invalid input (at token 0: 'no-such-command')\n", false, true},
		{"eos, an invalid input read as data", eos.Eos{}, "show no-such-thing",
			"show no-such-thing\n% Invalid input (at token 1: 'no-such-thing')\n", true, true},
		{"eos, a description saying not found, read as data", eos.Eos{}, "show running-config interfaces Loopback999",
			"show running-config interfaces Loopback999\ninterface Loopback999\n   description peer not found yet\n   ip address 10.255.99.1/32\n", true, false},
		// Refusals of a configuration session that no word of the list named
		// (cEOS 4.35.3F): every EOS refusal is a "%"
		// line under the command, whatever its words.
		{"eos, a VNI already mapped to another VRF", eos.Eos{}, "   vxlan vrf T-VIOLET vni 50001",
			"r1(config-s-PM40_1_1_T-if-Vx1)#   vxlan vrf T-VIOLET vni 50001\n% VRF T-BLUE is already mapped to VNI 50001\n", false, true},
		{"eos, an RD already in use", eos.Eos{}, "      rd 10.0.0.1:50001",
			"r1(config-s-PM40_1_1_T-router-bgp-vrf-T-VIOLET)#      rd 10.0.0.1:50001\n% RD 10.0.0.1:50001 already in use by VRF T-BLUE\n", false, true},
		{"eos, a VLAN already mapped to a VNI", eos.Eos{}, "   vxlan vlan 10 vni 10040",
			"r1(config-s-PM40_1_1_T-if-Vx1)#   vxlan vlan 10 vni 10040\n% VLAN 10 is already mapped to VNI 10010\n", false, true},
		{"eos, an address already assigned", eos.Eos{}, "   ip address virtual 10.100.10.1/24",
			"r1(config-s-PM40_1_1_T-if-Vl10)#   ip address virtual 10.100.10.1/24\n% Address 10.100.10.1 is already assigned to interface Vlan10\n", false, true},
		{"eos, a refusal with CRLF line ends", eos.Eos{}, "   vxlan vrf T-VIOLET vni 50001",
			"r1(config-s-PM40_1_1_T-if-Vx1)#   vxlan vrf T-VIOLET vni 50001\r\n% VRF T-BLUE is already mapped to VNI 50001\r\n", false, true},
		{"eos, a refusal of the new kind read as data", eos.Eos{}, "show session-config diffs",
			"show session-config diffs\n% No such session\n", true, true},
		{"eos, a rate with a % inside a line, read whole", eos.Eos{}, "show interfaces counters rates",
			"show interfaces counters rates\nPort      Name   Intvl  In Kbps      %   In Pps\nEt1               5:00      1.6   0.0%        0\n", false, false},
		{"eos, a % in the echoed command", eos.Eos{}, "   description 50% of traffic",
			"r1(config-if-Et3)#   description 50% of traffic\n", false, false},
		{"eos, a %Cpu line of a top, read whole", eos.Eos{}, "show processes top once",
			"show processes top once\ntop - 17:20:01 up 2:51,  0 users,  load average: 0.40, 0.31, 0.30\n%Cpu(s):  2.3 us,  1.1 sy,  0.0 ni, 96.4 id\n", false, false},
		{"eos, a % alone on a line", eos.Eos{}, "show version",
			"show version\n%\nArista cEOSLab\n", false, false},
		{"eos, a ! line that refuses, caught by its words", eos.Eos{}, "no ip virtual-router mac-address 00:1c:73:00:00:99",
			"r1(config-s-PM25_1_2_T)#no ip virtual-router mac-address 00:1c:73:00:00:99\n! MAC address could not be removed: Address not found\n", false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := refused(c.netos, c.answer, c.command, c.data); got != c.want {
				t.Errorf("refused = %v, want %v", got, c.want)
			}
		})
	}
}

// Each of these boxes writes a refusal just under the echo of the command, alone
// (EOS) or under a caret line (NX-OS, IOS-XE): a data answer is read that far
// only.
func TestRefusals_TheDriversSayWhereTheyAre(t *testing.T) {
	cases := []struct {
		name  string
		netos ssh_netos.Netos
		want  int
	}{
		{"srlinux", srlinux.SrLinux{}, 2},
		{"nxos", nxos.NxOs{}, 2},
		{"ios-xe", ios_xe.IosXE{}, 2},
		{"eos", eos.Eos{}, 1},
	}
	for _, c := range cases {
		head, ok := c.netos.(ssh_netos.ErrorHead)
		if !ok {
			t.Errorf("%s does not say where its refusals are (ErrorHeadLines)", c.name)
			continue
		}
		if got := head.ErrorHeadLines(); got != c.want {
			t.Errorf("%s ErrorHeadLines = %d, want %d", c.name, got, c.want)
		}
	}
}
