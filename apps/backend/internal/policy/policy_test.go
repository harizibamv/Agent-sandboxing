package policy

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const rule = `{"profiles":{},"policies":{"p":{"rules":[{"host":"HOST","methods":["GET"],"path_prefixes":["/pkg"],"scheme":"https","port":443,"pin_address":"PIN"}]}}}`

func parse(host, pin string) error {
	_, err := Parse([]byte(strings.NewReplacer("HOST", host, "PIN", pin).Replace(rule)))
	return err
}

func TestR2_PolicyFileCannotPinDangerousAddresses(t *testing.T) {
	require.NoError(t, parse("registry.internal", "10.1.2.3"))
	for _, pin := range []string{"127.0.0.1", "169.254.169.254", "::1", "fe80::1", "::ffff:169.254.169.254", "0.0.0.0", "224.0.0.1"} {
		require.Error(t, parse("registry.internal", pin), pin)
	}
	require.Error(t, parse("169.254.169.254", ""), "a rule host must be a name")
}

func TestUnknownFieldIsAnError(t *testing.T) {
	_, err := Parse([]byte(`{"policies":{"p":{"rulez":[]}}}`))
	require.Error(t, err)
}

func TestR2_MatchIsDefaultDeny(t *testing.T) {
	e := Egress{Rules: []Rule{{Host: "h", Methods: []string{"GET"}, PathPrefixes: []string{"/pkg"}}}}
	require.NotNil(t, e.Match("h", "GET", "/pkg/x"))
	require.NotNil(t, e.Match("h", "GET", "/pkg"))
	require.Nil(t, e.Match("h", "GET", "/pkgevil"), "a prefix must end at a path separator")
	require.Nil(t, e.Match("h", "POST", "/pkg/x"))
	require.Nil(t, e.Match("other", "GET", "/pkg/x"))
	require.Nil(t, Egress{}.Match("h", "GET", "/"))
}
