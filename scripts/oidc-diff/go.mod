module github.com/OttawaCloudConsulting/decant-server/scripts/oidc-diff

go 1.27

toolchain go1.27.5

require (
	github.com/OttawaCloudConsulting/decant-server v0.0.0
	github.com/coreos/go-oidc/v3 v3.22.0
)

require (
	github.com/go-jose/go-jose/v4 v4.1.8 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
)

replace github.com/OttawaCloudConsulting/decant-server => ../..
