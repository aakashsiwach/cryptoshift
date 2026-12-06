# Releasing to Maven Central

Releases are published by `.github/workflows/release.yml` when a `v*` tag is pushed.
The `main` branch stays on a `-SNAPSHOT` version; the workflow sets the real version from the tag.

## One-time setup (maintainer)

1. **Central Portal account.** Sign in at <https://central.sonatype.com> with the GitHub account
   `aakashsiwach`. The `io.github.aakashsiwach` namespace is verified automatically for GitHub sign-ins;
   check it shows as *Verified* under **Namespaces**.
2. **Publishing token.** In the portal: **View Account → Generate User Token**. Copy the username and
   password it shows.
3. **GPG key** (on your own machine):
   ```bash
   gpg --full-generate-key                      # RSA 4096, your name + email, strong passphrase
   gpg --list-secret-keys --keyid-format LONG   # note the key ID after "rsa4096/"
   gpg --keyserver keyserver.ubuntu.com --send-keys <KEY_ID>
   gpg --armor --export-secret-keys <KEY_ID>    # copy the whole block for the secret below
   ```
4. **GitHub secrets** (repo **Settings → Secrets and variables → Actions → New repository secret**):

   | Secret | Value |
   |---|---|
   | `CENTRAL_USERNAME` | token username from step 2 |
   | `CENTRAL_TOKEN` | token password from step 2 |
   | `GPG_PRIVATE_KEY` | armored private key block from step 3 |
   | `GPG_PASSPHRASE` | the key's passphrase |

Never commit any of these values.

## Each release

```bash
git checkout main && git pull
git tag v0.1.0
git push origin v0.1.0
```

The workflow builds, runs all tests, signs, uploads and waits until Central reports the release as
published, then creates a GitHub release with generated notes. Artifacts usually appear on
<https://central.sonatype.com/artifact/io.github.aakashsiwach/cryptoshift-spring-boot-starter> within
about 30 minutes. A published version can never be changed or deleted, so tag carefully.

Published modules: `cryptoshift-parent`, `cryptoshift-core`, `cryptoshift-spring-boot-autoconfigure`,
`cryptoshift-spring-boot-starter`. The sample is not published.
