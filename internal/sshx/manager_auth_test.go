package sshx

import (
	"strings"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestSSHAgentAuthenticationFailsClosedWithoutSocket(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	method, closer, err := authMethod(domain.ServerSecret{Server: domain.Server{AuthType: domain.AuthSSHAgent}})
	if err == nil || method != nil || closer != nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("method=%v closer=%v err=%v", method, closer, err)
	}
}

func TestSSHCertificateAuthenticationRejectsNonCertificate(t *testing.T) {
	_, _, err := authMethod(domain.ServerSecret{Server: domain.Server{AuthType: domain.AuthSSHCert}, Credential: "not-a-key", Certificate: "not-a-certificate"})
	if err == nil {
		t.Fatal("invalid SSH certificate material was accepted")
	}
}
