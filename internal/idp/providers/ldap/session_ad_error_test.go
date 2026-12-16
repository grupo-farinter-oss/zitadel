package ldap

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
)

func TestUserBindError(t *testing.T) {
	adError := func(code uint16, data string) error {
		return ldap.NewError(code, errors.New("80090308: LdapErr: DSID-0C0904AE, comment: AcceptSecurityContext error, data "+data+", v3839\x00"))
	}
	tests := []struct {
		name string
		err  error
		want error
	}{
		{"wrong password", adError(ldap.LDAPResultInvalidCredentials, "52e"), ErrFailedLogin},
		{"password expired", adError(ldap.LDAPResultInvalidCredentials, "532"), ErrPasswordExpired},
		{"must change password", adError(ldap.LDAPResultInvalidCredentials, "773"), ErrPasswordExpired},
		{"account locked", adError(ldap.LDAPResultInvalidCredentials, "775"), ErrAccountLocked},
		{"account disabled", adError(ldap.LDAPResultInvalidCredentials, "533"), ErrFailedLogin},
		{"other result code", adError(ldap.LDAPResultBusy, "532"), ErrFailedLogin},
		{"no AD diagnostic", ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials")), ErrFailedLogin},
		{"not an ldap error", errors.New("data 532"), ErrFailedLogin},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := userBindError(tt.err)
			assert.Equal(t, tt.want, got)
			assert.ErrorIs(t, got, ErrFailedLogin)
		})
	}
}
