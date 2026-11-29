package main

import (
	"fmt"
	"os"
	"path/filepath"

	amf "github.com/free5gc/amf/pkg/factory"
	ausf "github.com/free5gc/ausf/pkg/factory"
	chf "github.com/free5gc/chf/pkg/factory"
	nef "github.com/free5gc/nef/pkg/factory"
	nrf "github.com/free5gc/nrf/pkg/factory"
	nssf "github.com/free5gc/nssf/pkg/factory"
	pcf "github.com/free5gc/pcf/pkg/factory"
	smf "github.com/free5gc/smf/pkg/factory"
	udm "github.com/free5gc/udm/pkg/factory"
	udr "github.com/free5gc/udr/pkg/factory"
)

type configuration interface {
	GetTLSVerify() bool
	GetNfInstanceId() string
}

func check[T configuration](name string, load func(string) (T, error)) {
	cfg, err := load(filepath.Join(os.Args[1], name+"cfg.yaml"))
	if err != nil {
		fmt.Fprintln(os.Stderr, name, err)
		os.Exit(1)
	}
	if !cfg.GetTLSVerify() || cfg.GetNfInstanceId() == "" {
		panic("invalid secure configuration: " + name)
	}
	fmt.Println(name, "secure configuration PASS")
}
func main() {
	check("nrf", nrf.ReadConfig)
	check("amf", amf.ReadConfig)
	check("smf", smf.ReadConfig)
	check("udr", udr.ReadConfig)
	check("pcf", pcf.ReadConfig)
	check("udm", udm.ReadConfig)
	check("nssf", nssf.ReadConfig)
	check("ausf", ausf.ReadConfig)
	check("chf", chf.ReadConfig)
	check("nef", nef.ReadConfig)
}
