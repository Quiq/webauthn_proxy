package user

import (
	"bytes"
	"crypto/rand"
	b64 "encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type User struct {
	ID          uint64
	Name        string
	DisplayName string
	Credentials []webauthn.Credential
}

func NewUser(name string) *User {
	user := &User{}
	user.ID = randomUint64()
	user.Name = name
	user.DisplayName = name

	return user
}

// Clone returns a copy of the user with its own list of credentials
func (u User) Clone() User {
	u.Credentials = slices.Clone(u.Credentials)
	return u
}

// Return user credential by ID. The result points into the user credentials list,
// so changes made through it are visible to everyone sharing that list.
func (u User) CredentialById(id []byte) (*webauthn.Credential, error) {
	for i := range u.Credentials {
		if bytes.Equal(u.Credentials[i].ID, id) {
			return &u.Credentials[i], nil
		}
	}

	return nil, fmt.Errorf("Failed to find credential ID %x for User %s", id, u.Name)
}

func (u User) Marshal() (string, error) {
	marshaledUser, err := json.Marshal(u)
	if err != nil {
		return "", err
	}

	encodedUser := b64.StdEncoding.EncodeToString([]byte(marshaledUser))

	return encodedUser, nil
}

func UnmarshalUser(user string) (*User, error) {
	decodedUser, err := b64.StdEncoding.DecodeString(user)
	if err != nil {
		return NewUser("error"), err
	}

	unmarshaledUser := &User{}
	if err = json.Unmarshal(decodedUser, &unmarshaledUser); err != nil {
		return NewUser("error"), err
	}

	return unmarshaledUser, nil
}

// Set user registration options, such as excluding registered credentials
func (u User) UserRegistrationOptions(credCreateOptions *protocol.PublicKeyCredentialCreationOptions) error {
	credExcludeList := []protocol.CredentialDescriptor{}
	for _, cred := range u.Credentials {
		descriptor := protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: cred.ID,
		}
		credExcludeList = append(credExcludeList, descriptor)
	}

	credCreateOptions.CredentialExcludeList = credExcludeList
	return nil
}

func (u User) WebAuthnID() []byte {
	buf := make([]byte, binary.MaxVarintLen64)
	binary.PutUvarint(buf, uint64(u.ID))
	return buf
}

// WebAuthnIcon is not (yet) implemented
func (u User) WebAuthnIcon() string {
	return ""
}

func (u User) WebAuthnName() string {
	return u.Name
}

func (u User) WebAuthnDisplayName() string {
	return u.DisplayName
}

func (u *User) AddCredential(cred webauthn.Credential) {
	u.Credentials = append(u.Credentials, cred)
}

func (u User) WebAuthnCredentials() []webauthn.Credential {
	return u.Credentials
}

func randomUint64() uint64 {
	buf := make([]byte, 8)
	rand.Read(buf)
	return binary.LittleEndian.Uint64(buf)
}
