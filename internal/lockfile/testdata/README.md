# lockfile test fixtures

Each file below was written by a real tool on the development Mac on 2026-12-10.
`go run ./scripts/redact-fixtures` then replaced personal names and email addresses with
placeholders and trimmed descriptions longer than 200 characters. Nothing else was changed.
`$R` is the repository root, and each command ran in an empty scratch folder.

`ci-load.syft.cdx.json`: syft 1.57.2, from `ci-load`'s lockfile, 2,057 components:

```sh
mkdir ci-load && cp $R/scripts/slice-e2e/lockfiles/ci-load/package*.json ci-load/
(cd ci-load && syft scan dir:. -q -o cyclonedx-json=../ci-load.syft.cdx.json)
```

`maven-package.cdx.json`: the CycloneDX Maven plugin 2.9.3 with mvn 3.10.2, from Maven
Central, 39 components:

```sh
cp -R $R/scripts/slice-e2e/lockfiles/maven-package mvnp && echo '<settings/>' > settings-direct.xml
cd mvnp && mvn -B -ntp -q -s ../settings-direct.xml -Dmaven.repo.local=$PWD/../m2 \
  org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeBom -DoutputFormat=json -DoutputName=maven-package.cdx
# the file is target/maven-package.cdx.json
```

`ci-load.lock-v2.json`: npm 11.7.0 converted `ci-load`'s version 3 lockfile to version 2
with every version unchanged. It is the `package-lock.json` that the commands leave in `v2`,
renamed so that the repository's `npm audit` hook, which matches `package-lock.json`, does
not read it as a project's lockfile:

```sh
mkdir v2 && cp $R/scripts/slice-e2e/lockfiles/ci-load/package*.json v2/ && cd v2
printf 'registry=https://registry.npmjs.org/\nupdate-notifier=false\ncache=%s/npmcache\n' "$PWD/.." > npmrc
NPM_CONFIG_USERCONFIG=$PWD/npmrc NPM_CONFIG_GLOBALCONFIG=/dev/null \
  npm install --package-lock-only --lockfile-version 2 --ignore-scripts --no-audit --no-fund
```

`requirements-shapes.txt` is written by hand: the requirement shapes that the check reads
and the lines that it skips.

syft was already installed in `~/.local/bin`, and the Maven plugin and npm wrote their
downloads into the scratch folder, so no tool was installed for these fixtures.
