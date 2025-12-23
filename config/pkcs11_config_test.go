package config

import (
	"testing"

	yaml "go.yaml.in/yaml.v3"

	"github.com/stretchr/testify/require"
)

func TestPKCS11ConfigList_Unmarshal_ScalarAndCSV(t *testing.T) {
	var cfg struct {
		PKCS11 []pkcs11Key `yaml:"pkcs11"`
	}

	yamlData := []byte("pkcs11: pkcs11:object=one,pkcs11:object=two")
	require.NoError(t, yaml.Unmarshal(yamlData, &cfg))
	require.Len(t, cfg.PKCS11, 2)
	require.Equal(t, "pkcs11:object=one", cfg.PKCS11[0].URI)
	require.Equal(t, "pkcs11:object=two", cfg.PKCS11[1].URI)
}

func TestPKCS11ConfigList_Unmarshal_SequenceMixed(t *testing.T) {
	var cfg struct {
		PKCS11 []pkcs11Key `yaml:"pkcs11"`
	}

	yamlData := []byte(`
pkcs11:
  - pkcs11:object=a
  - uri: pkcs11:object=b
    cert: "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n"
`)
	require.NoError(t, yaml.Unmarshal(yamlData, &cfg))
	require.Len(t, cfg.PKCS11, 2)
	require.Equal(t, "pkcs11:object=a", cfg.PKCS11[0].URI)
	require.Equal(t, "pkcs11:object=b", cfg.PKCS11[1].URI)
	require.Contains(t, cfg.PKCS11[1].Cert, "BEGIN CERTIFICATE")
}

func TestPKCS11ConfigList_Unmarshal_Mapping(t *testing.T) {
	var cfg struct {
		PKCS11 []pkcs11Key `yaml:"pkcs11"`
	}

	yamlData := []byte(`
pkcs11:
  uri: pkcs11:object=single
  cert: certdata
`)
	require.NoError(t, yaml.Unmarshal(yamlData, &cfg))
	require.Len(t, cfg.PKCS11, 1)
	require.Equal(t, "pkcs11:object=single", cfg.PKCS11[0].URI)
	require.Equal(t, "certdata", cfg.PKCS11[0].Cert)
}
