package envelope

import "testing"

func TestAssess(t *testing.T) {
	pq := Header{Postquantum: VerdictYes, StanzaTypes: []string{"mlkem768x25519"}}
	classic := Header{Postquantum: VerdictNo, StanzaTypes: []string{"X25519"}}
	mixedHeader := Header{Postquantum: VerdictNo, StanzaTypes: []string{"X25519", "mlkem768x25519"}}
	unknown := Header{Postquantum: VerdictUnknown, StanzaTypes: []string{"some-plugin"}}
	garbage := Header{Postquantum: "maybe", StanzaTypes: []string{"X25519"}}
	unknownWithPQ := Header{Postquantum: VerdictUnknown, StanzaTypes: []string{"mlkem768x25519", "some-plugin"}}
	grease := Header{Postquantum: VerdictNo, StanzaTypes: []string{"ssh-ed25519", "abc-grease"}}

	tests := []struct {
		name    string
		headers []Header
		want    Status
	}{
		{"no headers", nil, Indeterminate},
		{"single pq", []Header{pq}, PostQuantum},
		{"single classic", []Header{classic}, Legacy},
		{"classic and pq stanzas in one header", []Header{mixedHeader}, Mixed},
		{"classic and pq across headers", []Header{pq, classic}, Mixed},
		{"unknown only", []Header{unknown}, Indeterminate},
		{"unknown with pq", []Header{pq, unknown}, Indeterminate},
		{"unknown with classic is still legacy", []Header{unknown, classic}, Legacy},
		{"unexpected verdict is unknown", []Header{garbage}, Indeterminate},
		{"grease stanza is not post-quantum", []Header{grease}, Legacy},
		{"pq stanza in an unknown header with classic elsewhere", []Header{unknownWithPQ, classic}, Mixed},
		{"pq stanza in an unknown header alone", []Header{unknownWithPQ}, Indeterminate},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Assess(tt.headers); got != tt.want {
				t.Errorf("Assess() = %q, want %q", got, tt.want)
			}
		})
	}
}
