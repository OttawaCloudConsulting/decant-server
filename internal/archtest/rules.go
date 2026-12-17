// SPDX-License-Identifier: AGPL-3.0-or-later

package archtest

import (
	"slices"
	"strings"
)

type rule struct {
	name      string
	applies   func(from string) bool
	forbidden func(imp importRef) bool
}

func isAdapter(pkg string) bool {
	return under(pkg, "internal/adapter") && !under(pkg, "internal/adapter/adaptertest")
}

// adapterStdlib is every standard-library package an adapter may import, matched exactly:
// a subtree would admit crypto/tls under crypto and path/filepath under path.
var adapterStdlib = []string{
	"bytes", "cmp", "context", "errors", "fmt", "hash", "html", "io", "iter", "maps", "math",
	"path", "regexp", "slices", "sort", "strconv", "strings", "time",
	"unicode", "unicode/utf16", "unicode/utf8",
	"crypto/md5", "crypto/sha1", "crypto/sha256", "crypto/sha512",
	"encoding/base64", "encoding/hex", "encoding/json", "encoding/json/jsontext", "encoding/json/v2", "encoding/xml",
	"net/url",
}

// adapterModules is every third-party module an adapter may import. Adding one is a reviewed change here.
var adapterModules = []string{"go.yaml.in/yaml/v3"}

// vercmpModules holds vercmp's one pinned comparison module, chosen in P3.
var vercmpModules = []string{"deps.dev/util/semver"}

var databaseDrivers = []string{
	"modernc.org/sqlite",
	"github.com/mattn/go-sqlite3",
	"github.com/ncruces/go-sqlite3",
	"zombiezen.com/go/sqlite",
	"crawshaw.io/sqlite",
	"github.com/jackc/pgx",
	"github.com/lib/pq",
}

var objectStorageSDKs = []string{
	"github.com/aws/aws-sdk-go",
	"github.com/aws/aws-sdk-go-v2/service/s3",
	"github.com/aws/aws-sdk-go-v2/feature/s3",
	"cloud.google.com/go/storage",
	"github.com/Azure/azure-sdk-for-go/sdk/storage",
	"github.com/minio/minio-go",
}

var rules = []rule{
	{
		name:    "adapters import only the allow-listed standard-library packages and modules, core, adapter and vercmp",
		applies: isAdapter,
		forbidden: func(imp importRef) bool {
			switch imp.kind {
			case stdlib:
				return !slices.Contains(adapterStdlib, imp.path)
			case local:
				return !slices.Contains([]string{"internal/core", "internal/adapter", "internal/vercmp"}, imp.path)
			}
			return !underAny(imp.path, adapterModules...)
		},
	},
	{
		name: "only gateway and cmd import adapter implementations",
		applies: func(from string) bool {
			return !isAdapter(from) && !underAny(from, "cmd", "internal/gateway")
		},
		forbidden: func(imp importRef) bool {
			return imp.kind == local && strings.HasPrefix(imp.path, "internal/adapter/") &&
				!under(imp.path, "internal/adapter/adaptertest")
		},
	},
	{
		name:    "gateway and policy never import the report projection",
		applies: func(from string) bool { return underAny(from, "internal/gateway", "internal/policy") },
		forbidden: func(imp importRef) bool {
			return imp.kind == local && under(imp.path, "internal/report")
		},
	},
	{
		name:    "only store imports database drivers",
		applies: func(from string) bool { return !under(from, "internal/store") },
		forbidden: func(imp importRef) bool {
			return imp.kind == external && underAny(imp.path, databaseDrivers...)
		},
	},
	{
		name:    "only cache/blob/* imports object-storage SDKs",
		applies: func(from string) bool { return !strings.HasPrefix(from, "internal/cache/blob/") },
		forbidden: func(imp importRef) bool {
			return imp.kind == external && underAny(imp.path, objectStorageSDKs...)
		},
	},
	{
		name:    "vercmp imports only the standard library, core and its comparison module",
		applies: func(from string) bool { return under(from, "internal/vercmp") },
		forbidden: func(imp importRef) bool {
			switch imp.kind {
			case local:
				return imp.path != "internal/core"
			case external:
				return !underAny(imp.path, vercmpModules...)
			}
			return false
		},
	},
	{
		name:    "lockfile imports only the standard library and core",
		applies: func(from string) bool { return under(from, "internal/lockfile") },
		forbidden: func(imp importRef) bool {
			return imp.kind == external || imp.kind == local && imp.path != "internal/core"
		},
	},
	{
		name:      "identity/oidc imports only the standard library",
		applies:   func(from string) bool { return under(from, "internal/identity/oidc") },
		forbidden: func(imp importRef) bool { return imp.kind != stdlib },
	},
	{
		name:      "ui imports only the standard library",
		applies:   func(from string) bool { return under(from, "internal/ui") },
		forbidden: func(imp importRef) bool { return imp.kind != stdlib },
	},
}
