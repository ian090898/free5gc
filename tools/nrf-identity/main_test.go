package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestProvisionedIdentityAndConfigBindings(t *testing.T) {
	out := filepath.Join(t.TempDir(), "deployment")
	if err := provision("../../config", out, "sbi.free5gc.test"); err != nil {
		t.Fatal(err)
	}
	var entries map[string]identity
	raw, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	manifestBefore := string(raw)
	caPEM, err := os.ReadFile(filepath.Join(out, "ca", "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("invalid CA")
	}
	if len(entries) != len(functions) {
		t.Fatal("missing NF identities")
	}
	ids := make(map[string]bool)
	for nf, entry := range entries {
		if ids[entry.ID] {
			t.Fatal("duplicate identity")
		}
		ids[entry.ID] = true
		keyPair, err := tls.LoadX509KeyPair(filepath.Join(out, nf, "nf.pem"), filepath.Join(out, nf, "nf.key"))
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(keyPair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
			if _, err = cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: entry.DNS, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
				t.Fatal(err)
			}
		}
		if len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:uuid:"+entry.ID {
			t.Fatal("certificate ID mismatch")
		}
		var document map[string]any
		raw, err := os.ReadFile(entry.Config)
		if err != nil {
			t.Fatal(err)
		}
		if err = yaml.Unmarshal(raw, &document); err != nil {
			t.Fatal(err)
		}
		config, err := mapValue(document, "configuration")
		if err != nil {
			t.Fatal(err)
		}
		if config["nfInstanceId"] != entry.ID {
			t.Fatal("config ID mismatch")
		}
		if mongodb, ok := config["mongodb"].(map[string]any); ok && mongodb["name"] != "free5gc_issue1222_lab" {
			t.Fatal("database not isolated")
		}
		sbi, err := mapValue(config, "sbi")
		if err != nil {
			t.Fatal(err)
		}
		section := "tls"
		if nf == "nrf" {
			section = "cert"
		}
		certConfig, err := mapValue(sbi, section)
		if err != nil {
			t.Fatal(err)
		}
		if certConfig["verify"] != true || sbi["scheme"] != "https" || sbi["registerIPv4"] != entry.DNS {
			t.Fatalf("insecure %s configuration", nf)
		}
	}
	// A restart reuses the deployment. Reprovisioning cannot replace stable IDs/keys.
	if err = provision("../../config", out, "sbi.free5gc.test"); err == nil {
		t.Fatal("existing deployment was overwritten")
	}
	after, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != manifestBefore {
		t.Fatal("manifest was changed")
	}
}
