# Issue 1222 integration handoff

This branch supplies provisioning tools and pins the Fork sources for your integration tests. It does not claim complete free5GC security/E2E acceptance.

- NRF submodule: `ian090898/nrf`, `ac53c805228abdafbc86869fdaa3bcbda099108c`.
- Shared OpenAPI: `ian090898/openapi`, `86ad141ffc96cbcf1646a79394535a9a7120f71e`.
- Machine-readable pins: `tools/issue1222-versions.json`.
- The `NRF Issue 1222` workflow checks the pinned NRF/OpenAPI combination on Ubuntu with real MongoDB, and the provisioning tool separately. It does not run UE/PDU E2E.

## Use the same OpenAPI fork for all NF builds

Initialize submodules on this branch; its NRF submodule URL points to your Fork so the pinned commit is reachable. Clone the OpenAPI Fork beside this checkout and check out the exact commit above. Before building NFs, create an explicit local workspace (shown for Bash from this repository root):

```bash
git submodule update --init --recursive
go work init ./NFs/nrf ../openapi-issue1222
go work use ./NFs/{amf,smf,udr,pcf,udm,nssf,ausf,chf,nef} ./tools/nrf-identity
```

The workspace files are ignored, not committed. Keep that workspace active for every NF build. The standalone NF go.mod files still reference upstream OpenAPI releases, which do not contain the new mTLS configuration API. Building them outside this workspace will not enable the shared client changes.

Generate new laboratory identities/configuration using `tools/nrf-identity`, preserve that output for restarts, supply DNS/hosts mappings from the generated `hosts` file, and set each NF's distinct `FREE5GC_SBI_TLS_CONFIG` before startup. See the NRF branch's `docs/issue-1222-deployment.md` and `docs/issue-1222-validation.md` for commands and existing evidence. Do not reuse generated Windows absolute paths on Linux.

## Runtime setup still requiring your integration environment

Local testing was stopped at your request. Real MongoDB concurrency and real TLS/router storage tests passed. Real Linux NRF, AMF, UDR, PCF, UDM, NSSF, AUSF, CHF and NEF processes were observed running; NF registrations, OAuth token calls and heartbeats succeeded. AMF was also restarted with the same identity. This is distinct from complete NRF-process recovery or UE/PDU E2E.

The temporary container harness omitted SMF's auxiliary `config/uerouting.yaml`; supply it with SMF's `-u` option or run from the normal free5gc repository layout. CHF SBI registered, but its additional billing-service TLS paths still referenced `cert/chf.pem`/`cert/chf.key`, and no Webconsole FTP peer was running. Configure those paths/peers for a complete charging setup. Provisioning currently updates SBI certificate configuration; it does not rewrite every auxiliary TLS consumer. UPF, subscriber data, UE/RAN and kernel/network setup remain your integration responsibilities.

Registration PUT requires authenticated ownership independently of OAuth, and anonymous HTTP is rejected. PATCH/DELETE ownership hardening remains a separately documented limitation; do not treat this branch as verification that every management endpoint is secured. No private keys, generated credentials, binaries or raw runtime logs are included.
