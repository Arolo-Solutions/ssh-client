package ssh_netos

import (
	"github.com/Arolo-Solutions/ssh-client/netos/eos"
	"github.com/Arolo-Solutions/ssh-client/netos/huawei"
	ios_xe "github.com/Arolo-Solutions/ssh-client/netos/ios-xe"
	ios_xr "github.com/Arolo-Solutions/ssh-client/netos/ios-xr"
	"github.com/Arolo-Solutions/ssh-client/netos/junos"
	"github.com/Arolo-Solutions/ssh-client/netos/nxos"
	"github.com/Arolo-Solutions/ssh-client/netos/ocnos"
	"github.com/Arolo-Solutions/ssh-client/netos/routeros"
	"github.com/Arolo-Solutions/ssh-client/netos/srlinux"
	"github.com/Arolo-Solutions/ssh-client/netos/sros"
	"github.com/Arolo-Solutions/ssh-client/types"
)

const (
	IosXRKey    = "ios-xr"
	RouterOSKey = "routeros"
	EosKey      = "eos"
	SrLinuxKey  = "srlinux"
	NxOsKey     = "nxos"
	SrOsKey     = "sros"
	IosXEKey    = "ios-xe"
	JunosKey    = "junos"
	HuaweiKey   = "huawei"
	OcNosKey    = "ocnos"
)

type Netos interface {
	MatchPrompt(content string) bool
	HasError(content string) bool
	CleanShell() []string
	GetAutoResponses() []types.AutoResponse
}

// ErrorHead is implemented by a driver that knows where its box puts a
// refusal: in the first ErrorHeadLines lines of the answer, below the echo of
// the command. For an answer that is data (CommandOptions.DataAnswer), only
// they are read. 0 or less reads the whole answer.
type ErrorHead interface {
	ErrorHeadLines() int
}

// PromptContext is implemented by a driver whose box can print a line above
// its prompt, as Junos prints "[edit]" in configuration mode. The body of an
// answer (CommandOptions.Body) leaves that line out. IsPromptContext is given
// the line as a terminal shows it, blanks around it trimmed; it says whether
// the line is one, since a box does not always print it.
type PromptContext interface {
	IsPromptContext(line string) bool
}

func GetNetos(netosKey string) Netos {
	if netosKey == IosXRKey {
		return ios_xr.IosXR{}
	}

	if netosKey == RouterOSKey {
		return routeros.RouterOS{}
	}

	if netosKey == EosKey {
		return eos.Eos{}
	}

	if netosKey == SrLinuxKey {
		return srlinux.SrLinux{}
	}

	if netosKey == NxOsKey {
		return nxos.NxOs{}
	}

	if netosKey == SrOsKey {
		return sros.SrOs{}
	}

	if netosKey == IosXEKey {
		return ios_xe.IosXE{}
	}

	if netosKey == JunosKey {
		return junos.Junos{}
	}

	if netosKey == HuaweiKey {
		return huawei.Huawei{}
	}

	if netosKey == OcNosKey {
		return ocnos.OcNos{}
	}

	return nil
}
