package main

import "testing"

// TestFlagOrEnvPrecedence pins the identity env fallback precedence
// (flag > env > empty) shared by --namespace, --service-account, and
// --instance-id: the flag wins, the downward-API env is used when the
// flag is empty, and empty-after-fallback stays empty (fail closed).
func TestFlagOrEnvPrecedence(t *testing.T) {
	t.Setenv("EGRESS_NAMESPACE", "from-env")

	cases := []struct {
		name string
		flag string
		env  string
		want string
	}{
		{name: "flag wins over env", flag: "from-flag", env: "EGRESS_NAMESPACE", want: "from-flag"},
		{name: "env used when flag empty", flag: "", env: "EGRESS_NAMESPACE", want: "from-env"},
		{name: "empty when flag and env both unset", flag: "", env: "EGRESS_UNSET_VAR", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := flagOrEnv(tc.flag, tc.env); got != tc.want {
				t.Errorf("flagOrEnv(%q, %q) = %q, want %q", tc.flag, tc.env, got, tc.want)
			}
		})
	}
}
