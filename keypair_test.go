package secgen

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

type openSSHHeader struct {
	cipher string
	kdf    string
	rounds uint32
	pubKey []byte
}

func decodeOpenSSHHeader(t *testing.T, privatePEM string) openSSHHeader {
	t.Helper()

	block, _ := pem.Decode([]byte(privatePEM))
	if block == nil {
		t.Fatal("failed to decode PEM block")
	}
	if block.Type != "OPENSSH PRIVATE KEY" {
		t.Fatalf("unexpected PEM block type %q", block.Type)
	}
	data := block.Bytes
	if !bytes.HasPrefix(data, []byte(openSSHMagic)) {
		t.Fatal("missing openssh-key-v1 magic")
	}
	data = data[len(openSSHMagic):]

	readString := func(name string) []byte {
		t.Helper()
		if len(data) < 4 {
			t.Fatalf("truncated %s length", name)
		}
		n := binary.BigEndian.Uint32(data[:4])
		data = data[4:]
		if uint64(len(data)) < uint64(n) {
			t.Fatalf("truncated %s value", name)
		}
		s := data[:n]
		data = data[n:]
		return s
	}

	header := openSSHHeader{
		cipher: string(readString("cipher")),
		kdf:    string(readString("kdf")),
	}
	kdfOpts := readString("kdf options")
	if len(data) < 4 {
		t.Fatal("truncated nkeys")
	}
	nkeys := binary.BigEndian.Uint32(data[:4])
	data = data[4:]
	if nkeys != 1 {
		t.Fatalf("unexpected nkeys %d", nkeys)
	}
	header.pubKey = readString("public key")
	_ = readString("private key")
	if len(data) != 0 {
		t.Fatalf("unexpected %d trailing bytes", len(data))
	}

	if len(kdfOpts) > 0 {
		var opts struct {
			Salt   []byte
			Rounds uint32
		}
		if err := ssh.Unmarshal(kdfOpts, &opts); err != nil {
			t.Fatalf("failed to unmarshal kdf options: %v", err)
		}
		header.rounds = opts.Rounds
	}

	return header
}

func assertP384(t *testing.T, pubKey ssh.PublicKey) {
	t.Helper()

	cryptoPub, ok := pubKey.(ssh.CryptoPublicKey)
	if !ok {
		t.Fatal("public key does not implement ssh.CryptoPublicKey")
	}
	ecdsaPub, ok := cryptoPub.CryptoPublicKey().(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("unexpected crypto public key type %T", cryptoPub.CryptoPublicKey())
	}
	if name := ecdsaPub.Curve.Params().Name; name != "P-384" {
		t.Fatalf("unexpected curve %q", name)
	}
	if bits := ecdsaPub.Curve.Params().BitSize; bits != 384 {
		t.Fatalf("unexpected curve bit size %d", bits)
	}
}

func TestKeypair(t *testing.T) {
	public, private, err := Keypair()
	if err != nil {
		t.Fatalf("Keypair() error: %v", err)
	}

	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(public))
	if err != nil {
		t.Fatalf("failed to parse public key: %v", err)
	}
	if pubKey.Type() != "ecdsa-sha2-nistp384" {
		t.Fatalf("unexpected public key type %q", pubKey.Type())
	}
	assertP384(t, pubKey)

	signer, err := ssh.ParsePrivateKey([]byte(private))
	if err != nil {
		t.Fatalf("failed to parse private key: %v", err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), pubKey.Marshal()) {
		t.Fatal("private key public blob does not match public key")
	}

	header := decodeOpenSSHHeader(t, private)
	if header.cipher != "none" || header.kdf != "none" || header.rounds != 0 {
		t.Fatalf("unexpected header: cipher=%q kdf=%q rounds=%d", header.cipher, header.kdf, header.rounds)
	}
}

func TestKeypairWithPassphrase(t *testing.T) {
	const passphrase = "correct horse battery staple"

	public, private, err := KeypairWithPassphrase(passphrase)
	if err != nil {
		t.Fatalf("KeypairWithPassphrase() error: %v", err)
	}

	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(public))
	if err != nil {
		t.Fatalf("failed to parse public key: %v", err)
	}

	header := decodeOpenSSHHeader(t, private)
	if header.cipher != "aes256-ctr" || header.kdf != "bcrypt" || header.rounds != 100 {
		t.Fatalf("unexpected header: cipher=%q kdf=%q rounds=%d", header.cipher, header.kdf, header.rounds)
	}

	if _, err := ssh.ParsePrivateKey([]byte(private)); err == nil {
		t.Fatal("expected parsing encrypted key without passphrase to fail")
	}
	if _, err := ssh.ParsePrivateKeyWithPassphrase([]byte(private), []byte("wrong passphrase")); err == nil {
		t.Fatal("expected parsing encrypted key with wrong passphrase to fail")
	}

	signer, err := ssh.ParsePrivateKeyWithPassphrase([]byte(private), []byte(passphrase))
	if err != nil {
		t.Fatalf("failed to parse encrypted private key: %v", err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), pubKey.Marshal()) {
		t.Fatal("private key public blob does not match public key")
	}
	assertP384(t, signer.PublicKey())
}

func TestBcryptPBKDFErrors(t *testing.T) {
	tests := []struct {
		name     string
		password []byte
		salt     []byte
		rounds   int
		keyLen   int
		want     string
	}{
		{"empty password", []byte(""), []byte("salt"), 1, 32, "bcrypt_pbkdf: empty password"},
		{"zero rounds", []byte("pass"), []byte("salt"), 0, 32, "bcrypt_pbkdf: number of rounds is too small"},
		{"empty salt", []byte("pass"), []byte(""), 1, 32, "bcrypt_pbkdf: bad salt length"},
		{"keyLen too large", []byte("pass"), []byte("salt"), 1, 1025, "bcrypt_pbkdf: keyLen is too large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := bcryptPBKDF(tt.password, tt.salt, tt.rounds, tt.keyLen)
			if err == nil {
				t.Fatalf("expected error containing %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tt.want)
			}
		})
	}
}

func TestMarshalUnsupportedCurve(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate P-256 key: %v", err)
	}
	_, err = marshalOpenSSHPrivateKey(key, "pass")
	if err == nil {
		t.Fatal("expected error for unsupported curve")
	}
	if err.Error() != "secgen: unsupported ECDSA curve P-256" {
		t.Fatalf("unexpected error %q", err.Error())
	}
}

func TestOpenSSHCompatibility(t *testing.T) {
	sshKeygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}

	tests := []struct {
		name     string
		generate func() (string, string, error)
		args     func(path string) []string
	}{
		{
			name:     "unencrypted",
			generate: Keypair,
			args: func(path string) []string {
				return []string{"-y", "-f", path}
			},
		},
		{
			name: "encrypted",
			generate: func() (string, string, error) {
				return KeypairWithPassphrase("open-sesame")
			},
			args: func(path string) []string {
				return []string{"-y", "-P", "open-sesame", "-f", path}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			public, private, err := tt.generate()
			if err != nil {
				t.Fatalf("key generation error: %v", err)
			}

			path := filepath.Join(t.TempDir(), "id_ecdsa")
			if err := os.WriteFile(path, []byte(private), 0o600); err != nil {
				t.Fatalf("failed to write private key: %v", err)
			}

			cmd := exec.Command(sshKeygen, tt.args(path)...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("ssh-keygen failed: %v\n%s", err, out)
			}
			if got, want := strings.TrimSpace(string(out)), strings.TrimSpace(public); got != want {
				t.Fatalf("ssh-keygen output mismatch:\ngot:  %q\nwant: %q", got, want)
			}
		})
	}
}
