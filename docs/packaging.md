# Packaging and signing

## What ships today

`installer/Build-Package.ps1` produces a folder (zip it to distribute) with the app, RuleHelper, the collector, the
CLI and three scripts: `Install.ps1`, `Uninstall.ps1`, `Clear-History.ps1`. All three were verified in the VM
(`docs/vm-validation-install.md`).

| Platform | Built | Run |
|---|---|---|
| x64 | yes | verified in the VM (Windows 11 Pro 26300) |
| ARM64 | yes, 2026-12-22: all four programs are ARM64 images | **not run**: no ARM64 device or VM available |

`-Setup` also writes the `.zip` and `<package>-Setup.exe`, the one-file download (`src/NetAuditor.Setup`, .NET Framework 4.8). It carries the package and runs its `Install.ps1`, so there is still only one installation procedure. Verified on 2026-12-28 on the development computer: "Try it" unpacks, runs and cleans up. Its Install button has not been run yet.

The GitHub workflow (`.github/workflows/build.yml`) builds, tests and packages every commit. It has read-only permissions and no secrets, so what it builds is unsigned. Releases are the files of such a run, so they carry the runner's current .NET runtime and can be traced to a commit.

## Signing

Unsigned programs get a SmartScreen warning when downloaded, and an administrator cannot tell who built them.

```powershell
installer\Build-Package.ps1 -Platform x64 -CertificateThumbprint <thumbprint> [-TimestampServer <url>]
```

- Signs the product's own `.exe`/`.dll` files and the three scripts (SHA-256), with PowerShell's built-in
  `Set-AuthenticodeSignature`: no extra tool or dependency. The .NET runtime and Windows App SDK files keep their
  Microsoft signatures.
- The certificate must be a code-signing certificate with its private key, in `CurrentUser\My` or
  `LocalMachine\My`. A wrong thumbprint stops the build before anything is published.
- `-TimestampServer` keeps signatures valid after the certificate expires. It is the only network step: the file
  hashes go to the server you name, and nothing is contacted without it.
- Verified on 2026-12-22 with a throwaway self-signed certificate (deleted afterwards): 21 files signed and verified,
  third-party files untouched. A SmartScreen reputation needs a certificate from a public CA; an EV certificate
  earns it fastest.
- Signed scripts also run where the execution policy is `AllSigned`.

## Why scripts rather than an MSI or MSIX (for now)

The install has to do a few security-sensitive things exactly: create the service with a quoted path and the
allowed user's SID, set its service SID type, failure actions and optional privilege list, and refuse to run over
an existing install. The scripts do this in about 90 lines that an administrator can read before running, and they
are tested in the VM.

- **MSI (for example with the WiX Toolset):** the natural next step for fleets. It adds a build dependency whose
  licence and terms must be checked first (`docs/DEPENDENCIES.md`), and every custom action above would need the
  same VM verification again. Not started.
- **MSIX:** a packaged service needs restricted capabilities, a package-signing certificate trusted on every
  computer, and it changes where file and registry writes land, so the collector's admin-only folder checks and
  RuleHelper's elevation would have to be re-verified. Not a good fit for a LocalSystem collector today.
- **Managed fleets** can already deploy the signed package with their own tools (an Intune Win32 app or a
  Configuration Manager package that runs `Install.ps1`); see `docs/install.md` for the silent switches.
