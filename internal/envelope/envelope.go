// Package envelope turns the age headers found in a file into one envelope
// status: post-quantum, legacy, mixed or indeterminate.
//
// Parsing the header is not done here: it is delegated to a trusted
// age-inspect (see package ageinspect), because the age header parser is
// internal to filippo.io/age.
package envelope

import (
	"context"
	"io"
)

// Status is the post-quantum status of all the age envelopes in one file.
type Status string

const (
	// PostQuantum: every recipient stanza is known to be post-quantum.
	PostQuantum Status = "post-quantum"
	// Legacy: at least one stanza is classic and none is post-quantum.
	Legacy Status = "legacy"
	// Mixed: classic and post-quantum stanzas coexist. Security-wise this is
	// as weak as Legacy, since one classic stanza is enough to recover the key.
	Mixed Status = "mixed"
	// Indeterminate: the status could not be established.
	Indeterminate Status = "indeterminate"
)

// Verdict values reported by age-inspect in its "postquantum" field.
const (
	VerdictYes     = "yes"
	VerdictNo      = "no"
	VerdictUnknown = "unknown"
)

// Header is what age-inspect reports about one age header.
type Header struct {
	// Postquantum is age-inspect's own verdict: VerdictYes, VerdictNo or
	// VerdictUnknown.
	Postquantum string
	// StanzaTypes lists the recipient stanza types, in header order.
	StanzaTypes []string
}

// Inspector reads one age file (binary or armored) and reports its header
// without decrypting it.
type Inspector interface {
	Inspect(ctx context.Context, r io.Reader) (Header, error)
}

// postquantumStanzas mirrors postquantumStanzas in filippo.io/age v1.4.0
// internal/inspect/inspect.go. It is used only to tell Mixed from Legacy in
// headers that age-inspect did not judge "yes": the yes/no/unknown verdict
// itself always comes from age-inspect.
var postquantumStanzas = map[string]bool{
	"mlkem768x25519":              true,
	"scrypt":                      true,
	"mlkem768p256tagv2":           true,
	"mlkem768p256tag":             true,
	"age-encryption.org/fido2prf": true,
	"fido":                        true,
	"sntrup761x25519":             true,
}

// Assess combines the headers of one file into a single Status.
//
// One file can hold several headers: a sops file wraps its data key once per
// age recipient, each in its own age envelope. Any classic stanza anywhere
// makes the file Legacy (or Mixed when post-quantum stanzas are also present),
// because a single classic wrapper is enough to recover the data key. Without
// classic stanzas, any unknown verdict makes the file Indeterminate. No
// headers at all is Indeterminate too.
func Assess(headers []Header) Status {
	if len(headers) == 0 {
		return Indeterminate
	}
	var pq, classic, unknown int
	for _, h := range headers {
		switch h.Postquantum {
		case VerdictYes:
			pq++
		case VerdictNo:
			classic++
			pq += knownPostquantum(h.StanzaTypes)
		default:
			// VerdictUnknown, or a value this version does not know. Known
			// post-quantum stanzas in it still make a classic wrapper
			// elsewhere in the file Mixed rather than Legacy.
			unknown++
			pq += knownPostquantum(h.StanzaTypes)
		}
	}
	switch {
	case classic > 0 && pq > 0:
		return Mixed
	case classic > 0:
		return Legacy
	case unknown > 0:
		return Indeterminate
	default:
		return PostQuantum
	}
}

func knownPostquantum(stanzaTypes []string) int {
	n := 0
	for _, t := range stanzaTypes {
		if postquantumStanzas[t] {
			n++
		}
	}
	return n
}
