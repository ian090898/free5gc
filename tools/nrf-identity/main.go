// nrf-identity provisions an isolated direct-mTLS laboratory deployment.
// Production operators should supply their PKI and distribute keys per NF.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var functions = []string{"nrf", "amf", "smf", "udr", "pcf", "udm", "nssf", "ausf", "chf", "nef"}

type identity struct {
	ID        string `json:"id"`
	DNS       string `json:"dns"`
	IP        string `json:"ip"`
	TLSConfig string `json:"tlsConfig"`
	Config    string `json:"config"`
}

func main() {
	configDir := flag.String("config", "../../config", "source configuration directory")
	out := flag.String("out", "", "new output directory (must not exist)")
	domain := flag.String("domain", "sbi.free5gc.test", "DNS suffix; provision the emitted hosts mappings in the lab")
	flag.Parse()
	if err := provision(*configDir, *out, *domain); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func write(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

func mapValue(parent map[string]any, name string) (map[string]any, error) {
	m, ok := parent[name].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("configuration section %s is missing", name)
	}
	return m, nil
}

func serial() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128)) }

func provision(configDir, output, domain string) error {
	if output == "" {
		return fmt.Errorf("-out is required; no existing configuration is overwritten")
	}
	if !regexp.MustCompile(`^[a-z0-9]+([.-][a-z0-9]+)+$`).MatchString(domain) {
		return fmt.Errorf("invalid DNS suffix")
	}
	output, err := filepath.Abs(output)
	if err != nil {
		return err
	}
	if _, err = os.Stat(output); !os.IsNotExist(err) {
		return fmt.Errorf("output directory must not already exist")
	}
	// Read and validate all source configurations before generating any files.
	configs := make(map[string]map[string]any)
	documents := make(map[string]*yaml.Node)
	manifest := make(map[string]identity)
	for _, nf := range functions {
		raw, err := os.ReadFile(filepath.Join(configDir, nf+"cfg.yaml"))
		if err != nil {
			return err
		}
		var document map[string]any
		if err = yaml.Unmarshal(raw, &document); err != nil {
			return err
		}
		var syntax yaml.Node
		if err = yaml.Unmarshal(raw, &syntax); err != nil {
			return err
		}
		documents[nf] = &syntax
		configuration, err := mapValue(document, "configuration")
		if err != nil {
			return err
		}
		sbi, err := mapValue(configuration, "sbi")
		if err != nil {
			return err
		}
		ip, ok := sbi["bindingIPv4"].(string)
		if !ok || net.ParseIP(ip) == nil {
			return fmt.Errorf("%s requires a literal bindingIPv4", nf)
		}
		id, _ := configuration["nfInstanceId"].(string)
		if id == "" {
			id, err = newID()
			if err != nil {
				return err
			}
		}
		if !regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`).MatchString(id) {
			return fmt.Errorf("invalid %s nfInstanceId", nf)
		}
		manifest[nf] = identity{ID: strings.ToLower(id), DNS: nf + "." + domain, IP: ip,
			TLSConfig: filepath.Join(output, nf, "tls.json"), Config: filepath.Join(output, nf+"cfg.yaml")}
		configs[nf] = document
	}
	ids := make(map[string]bool)
	for _, entry := range manifest {
		if ids[entry.ID] {
			return fmt.Errorf("source NF IDs must be unique")
		}
		ids[entry.ID] = true
	}
	caKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	caSerial, err := serial()
	if err != nil {
		return err
	}
	ca := &x509.Certificate{SerialNumber: caSerial, Subject: pkix.Name{CommonName: "Issue 1222 isolated lab CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	caPath := filepath.Join(output, "ca", "root.pem")
	if err = write(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
		return err
	}
	caKeyPath := filepath.Join(output, "ca", "root.key")
	if err = write(caKeyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(caKey)}), 0o600); err != nil {
		return err
	}
	var hosts strings.Builder
	for _, nf := range functions {
		entry := manifest[nf]
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return err
		}
		sn, err := serial()
		if err != nil {
			return err
		}
		uri, err := url.Parse("urn:uuid:" + entry.ID)
		if err != nil {
			return err
		}
		leaf := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: entry.DNS},
			NotBefore: ca.NotBefore, NotAfter: time.Now().Add(30 * 24 * time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			DNSNames:    []string{strings.ToUpper(nf), entry.DNS}, IPAddresses: []net.IP{net.ParseIP(entry.IP)}, URIs: []*url.URL{uri}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		if err != nil {
			return err
		}
		certPath, keyPath := filepath.Join(output, nf, "nf.pem"), filepath.Join(output, nf, "nf.key")
		if err = write(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
			return err
		}
		if err = write(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
			return err
		}
		configuration, _ := mapValue(configs[nf], "configuration")
		sbi, _ := mapValue(configuration, "sbi")
		configuration["nfInstanceId"] = entry.ID
		sbi["scheme"], sbi["registerIPv4"] = "https", entry.DNS
		certSection := "tls"
		if nf == "nrf" {
			certSection = "cert"
		}
		sbi[certSection] = map[string]any{"pem": certPath, "key": keyPath, "verify": true}
		if nf == "nrf" {
			sbi["rootcert"] = map[string]any{"pem": caPath, "key": caKeyPath}
			configuration["MongoDBName"] = "free5gc_issue1222_lab"
		} else {
			configuration["nrfUri"] = "https://" + manifest["nrf"].DNS + ":8000"
			configuration["nrfCertPem"] = filepath.Join(output, "nrf", "nf.pem")
		}
		// Existing OAuth discovery/notification verification requires the NRF
		// certificate with its stable UUID URI SAN, not just the root CA file.
		// Preserve untouched YAML scalar spelling/types (e.g. a TAC of 000001
		// must not be rewritten to decimal 1). Only replace selected nodes.
		documentNode := documents[nf].Content[0]
		configNode := yamlMember(documentNode, "configuration")
		sbiNode := yamlMember(configNode, "sbi")
		if mongodb := yamlMember(configNode, "mongodb"); mongodb != nil {
			if err = setYAMLMember(mongodb, "name", "free5gc_issue1222_lab"); err != nil {
				return err
			}
		}
		for _, field := range []string{"nfInstanceId", "nrfUri", "nrfCertPem", "MongoDBName"} {
			if value, ok := configuration[field]; ok {
				if err = setYAMLMember(configNode, field, value); err != nil {
					return err
				}
			}
		}
		for _, field := range []string{"scheme", "registerIPv4", certSection, "rootcert"} {
			if value, ok := sbi[field]; ok {
				if err = setYAMLMember(sbiNode, field, value); err != nil {
					return err
				}
			}
		}
		rewriteNRFNode(configNode, "http://127.0.0.10:8000", "https://"+manifest["nrf"].DNS+":8000")
		raw, err := yaml.Marshal(documents[nf])
		if err != nil {
			return err
		}
		if err = write(entry.Config, raw, 0o600); err != nil {
			return err
		}
		tlsJSON, err := json.MarshalIndent(map[string]string{"caFile": caPath, "certFile": certPath, "keyFile": keyPath}, "", "  ")
		if err != nil {
			return err
		}
		if err = write(entry.TLSConfig, tlsJSON, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(&hosts, "%s %s\n", entry.IP, entry.DNS)
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err = write(filepath.Join(output, "manifest.json"), data, 0o600); err != nil {
		return err
	}
	if err = write(filepath.Join(output, "hosts"), []byte(hosts.String()), 0o644); err != nil {
		return err
	}
	fmt.Println("Provisioned laboratory identities and configs in", output)
	fmt.Println("Preserve manifest.json and per-NF keys for restart; configure the emitted DNS/hosts mappings before starting NFs.")
	return nil
}

func yamlMember(parent *yaml.Node, name string) *yaml.Node {
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == name {
			return parent.Content[i+1]
		}
	}
	return nil
}

func setYAMLMember(parent *yaml.Node, name string, value any) error {
	var node yaml.Node
	if err := node.Encode(value); err != nil {
		return err
	}
	if existing := yamlMember(parent, name); existing != nil {
		*existing = node
	} else {
		parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name}, &node)
	}
	return nil
}

func rewriteNRFNode(node *yaml.Node, old, replacement string) {
	if node.Kind == yaml.ScalarNode && (node.Value == old || strings.HasPrefix(node.Value, old+"/")) {
		node.Value = replacement + strings.TrimPrefix(node.Value, old)
	}
	for _, child := range node.Content {
		rewriteNRFNode(child, old, replacement)
	}
}
