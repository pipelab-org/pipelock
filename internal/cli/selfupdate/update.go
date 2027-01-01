// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package selfupdate implements the "pipelock update" command: a fail-closed
// self-updater that fetches a release archive from GitHub, verifies it against
// the published checksums and the native Ed25519 release manifest, optionally
// verifies the legacy cosign keyless signature when cosign is available, then
// replaces the running binary through the platform installation helper.
//
// Every verification failure leaves the installed binary untouched. Staging is
// on the target filesystem: Unix uses atomic rename; Windows renames the running
// image aside, installs the candidate, and restores the original on failure.
package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	releasetrust "github.com/luckyPipewrench/pipelock/internal/release"
)

// GitHub repository coordinates. The host is ours, so naming it is fine.
const (
	repoOwner = "luckyPipewrench"
	repoName  = "pipelock"

	// defaultAPIBase is the GitHub REST API base for release lookups. Tests
	// override this with an httptest server.
	defaultAPIBase = "https://api.github.com"

	// binaryName is the executable extracted from the release archive.
	binaryName = "pipelock"

	// checksumsFile and its signature/certificate companions, published by
	// GoReleaser alongside every release.
	checksumsFile = "checksums.txt"
	checksumsSig  = "checksums.txt.sig"
	checksumsPEM  = "checksums.txt.pem"

	// backupSuffix names the saved previous binary used by --rollback.
	backupSuffix = ".bak"

	// cosignBinary is the publisher-signature verifier we shell out to when present.
	cosignBinary = "cosign"

	// oidcIssuer is the keyless OIDC issuer GoReleaser signs under (GitHub Actions).
	oidcIssuer = "https://token.actions.githubusercontent.com"

	// releaseWorkflowIdentity is the exact GitHub Actions OIDC identity that
	// signs release checksums for a tag.
	releaseWorkflowIdentity = "https://github.com/luckyPipewrench/pipelock/.github/workflows/release.yaml@refs/tags/%s"

	// orgReleaseWorkflowIdentity is the same release workflow after the
	// repository moves to the pipelab-org organization. A certificate's
	// identity names the repository that signed it and does not follow
	// GitHub's redirects, so a binary that knew only the first identity would
	// refuse every release signed after the move. Each is still an exact
	// string bound to the requested tag; no pattern is accepted.
	orgReleaseWorkflowIdentity = "https://github.com/pipelab-org/pipelock/.github/workflows/release.yaml@refs/tags/%s"

	// previewWorkflowIdentity signs the checksums of public Preview builds. A
	// Preview is published from main by its own workflow, so its certificate
	// names that workflow and branch instead of a release tag. Accepted only
	// for a Preview tag, never for a release.
	previewWorkflowIdentity = "https://github.com/pipelab-org/pipelock/.github/workflows/preview.yaml@refs/heads/main"

	previewGuideURL = "https://github.com/pipelab-org/pipelock/blob/main/docs/guides/preview-builds.md"

	// releasePageSize is how many releases a Preview build reads to find the
	// newest one it may move to. It is GitHub's page limit.
	releasePageSize = 100

	// httpTimeout bounds every network operation.
	httpTimeout = 60 * time.Second

	// maxDownloadBytes caps archive/checksum downloads to defend against a
	// hostile or compromised release server streaming an unbounded body.
	maxDownloadBytes = 256 << 20 // 256 MiB

	// extractedBinaryPerm is intentionally 0o755: a binary MUST be executable.
	// This is the deliberate exception to the project-wide 0o600 file rule.
	extractedBinaryPerm = 0o755
)

// errors returned by the updater. errors.Is-comparable for tests and callers.
var (
	// ErrUpToDate is returned when the installed version is already current.
	ErrUpToDate = errors.New("already up to date")
	// ErrChecksumMismatch is returned when a downloaded archive's SHA256 does
	// not match the published checksum. Fail-closed: no changes applied.
	ErrChecksumMismatch = errors.New("archive checksum does not match published checksums.txt")
	// ErrVersionMismatch is retained for callers compiled against older versions.
	// The updater no longer executes a downloaded candidate to ask its version;
	// release.json is the signed version/asset binding.
	ErrVersionMismatch = errors.New("downloaded binary reports an unexpected version")
	// ErrSignatureVerify is returned when native release-manifest verification
	// fails, or when optional cosign verification is attempted and fails.
	// Fail-closed: no changes applied.
	ErrSignatureVerify = errors.New("publisher signature verification failed")
	// ErrSignatureUnavailable is retained for callers compiled against older
	// versions. Missing native release signing material now returns
	// ErrSignatureVerify instead; cosign absence is not fatal after native
	// Ed25519 verification succeeds.
	ErrSignatureUnavailable = errors.New("publisher signature verification unavailable")
	// ErrUnsupportedPlatform is returned for an OS/arch with no published asset.
	ErrUnsupportedPlatform = errors.New("no release asset for this OS/architecture")
	// ErrInvalidReleaseTag is returned when release metadata carries a tag that
	// is not a valid Pipelock product release tag. Callers distinguish this from
	// a transport or signature failure: it means the metadata itself is
	// malformed or does not describe a product release, so no asset from it
	// should be trusted.
	ErrInvalidReleaseTag = errors.New("release metadata tag is not a valid product release tag")
	// ErrPreviewNotAllowed is returned when a Stable install names a Preview.
	ErrPreviewNotAllowed = errors.New("not a Stable release")
	// ErrAssetNotFound is returned when the release has no matching archive asset.
	ErrAssetNotFound = errors.New("release asset not found")
	// ErrNotWritable is returned when the target binary or its directory is not
	// writable by the current user. Aborts before any destructive action.
	ErrNotWritable = errors.New("target binary path is not writable by the current user")
	// ErrUnsafeArchive is returned when an archive entry attempts path traversal
	// (zip-slip / tar "..") or carries an absolute path.
	ErrUnsafeArchive = errors.New("refusing unsafe archive entry")
	// ErrBinaryTooLarge is returned when an extracted/staged binary exceeds the
	// updater's bounded-copy limit. Fail-closed: no replacement is applied.
	ErrBinaryTooLarge = errors.New("binary exceeds updater size limit")
	// ErrNoBackup is returned by --rollback when no .bak backup exists.
	ErrNoBackup = errors.New("no previous binary backup found to roll back to")
)

// CommandRunner runs an external command and returns combined output. Injected
// so tests can stub cosign without a real binary.
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// defaultCommandRunner shells out for real.
func defaultCommandRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput() // #nosec G204 -- name is a fixed const (cosign); args are internally constructed
}

// Options configures an update operation. The cobra command fills defaults;
// tests drive these fields directly. Every external seam (release API, target
// path, OS/arch, cosign availability, command runner, output writers) is
// injectable.
type Options struct {
	// APIBase is the GitHub API base URL (no trailing slash). Default: GitHub.
	APIBase string
	// HTTPClient performs all downloads. Default: proxy-honoring client.
	HTTPClient *http.Client
	// TargetPath is the binary to replace. Default: resolved os.Executable().
	TargetPath string
	// CurrentVersion is the running version (cliutil.Version).
	CurrentVersion string
	// TargetVersion pins a specific tag (e.g. "v2.7.0"). Empty = latest.
	TargetVersion string
	// confirmedVersion is the version the prompt showed. Run stops if the
	// release it finds is another one. Empty = no prompt.
	confirmedVersion string
	// GOOS / GOARCH select the asset. Default: runtime values.
	GOOS, GOARCH string

	// CheckOnly reports status and makes no changes.
	CheckOnly bool
	// AssumeYes skips the interactive confirm (the cobra layer handles the prompt).
	AssumeYes bool
	// JSON requests machine-readable output (handled by the cobra layer).
	JSON bool
	// AllowUnsignedChecksums is a legacy cobra flag field retained for CLI
	// compatibility. It never bypasses native Ed25519 release-manifest
	// verification; checksum-only updates are not allowed.
	AllowUnsignedChecksums bool

	// ReleaseKeyringHex is the comma-separated Ed25519 public-key keyring used
	// to verify release.json. Default: internal/release.PublicKeyringHex.
	ReleaseKeyringHex string
	// ReleaseMLDSAKeyringHex is the comma-separated ML-DSA-87 keyring. When set,
	// release.json.mldsa is required too. Default: the keys compiled
	// in from internal/release/mldsa_keys.txt.
	ReleaseMLDSAKeyringHex string

	// CosignAvailable reports whether a cosign binary is usable. Default: PATH lookup.
	CosignAvailable func() bool
	// RunCommand executes cosign. Default: defaultCommandRunner.
	RunCommand CommandRunner

	// Stdout / Stderr for human messaging. Default: os.Stdout / os.Stderr.
	Stdout, Stderr io.Writer

	// trustWrite, when set, replaces the trust-file write. Tests use it to
	// make that write fail after the saved record has already been read.
	trustWrite func(path string, data []byte, perm os.FileMode) error
}

// compiledMLDSAKeys is a variable so tests don't depend on which keys are listed.
var compiledMLDSAKeys = releasetrust.MLDSAKeyringFor

// fillDefaults populates unset fields with real-world defaults. Returns an
// error if the target binary cannot be resolved.
func (o *Options) fillDefaults() error {
	if o.APIBase == "" {
		o.APIBase = defaultAPIBase
	}
	o.APIBase = strings.TrimRight(o.APIBase, "/")
	if o.HTTPClient == nil {
		o.HTTPClient = defaultHTTPClient()
	}
	if o.GOOS == "" {
		o.GOOS = runtime.GOOS
	}
	if o.GOARCH == "" {
		o.GOARCH = runtime.GOARCH
	}
	if o.CosignAvailable == nil {
		o.CosignAvailable = func() bool {
			_, err := exec.LookPath(cosignBinary)
			return err == nil
		}
	}
	if o.RunCommand == nil {
		o.RunCommand = defaultCommandRunner
	}
	if o.ReleaseKeyringHex == "" {
		o.ReleaseKeyringHex = releasetrust.PublicKeyringHex
	}
	if o.ReleaseMLDSAKeyringHex == "" {
		o.ReleaseMLDSAKeyringHex = compiledMLDSAKeys(o.CurrentVersion)
	}
	// NOTE: the keyring preflight deliberately does NOT run here.
	//
	// validate() runs for every selfupdate operation, including rollback, which
	// needs no keyring at all. Gating it here made a development build unable to
	// roll back, which is the over-strict direction: a gate that blocks a
	// legitimate operation gets disabled by the operator, and on a recovery path
	// that is worse than the late failure it was replacing.
	//
	// The preflight's real subject is a RELEASE CANDIDATE being deployed to
	// prove self-update, so its caller belongs in the release process, not in
	// the update command. See CheckKeyringPreflight in internal/release.
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	if o.TargetPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolving running binary: %w", err)
		}
		resolved, err := filepath.EvalSymlinks(exe)
		if err != nil {
			return fmt.Errorf("resolving symlinks for %q: %w", exe, err)
		}
		o.TargetPath = resolved
	}
	return nil
}

// defaultHTTPClient honors HTTPS_PROXY/HTTP_PROXY via the environment so the
// updater works inside a pipelock-contained environment.
func defaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout: httpTimeout,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
		},
	}
}

// release is the subset of the GitHub release JSON we consume.
type release struct {
	TagName string `json:"tag_name"`
	Draft   bool   `json:"draft"`
	Assets  []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

// Status is the machine-readable result of a check or update.
type Status struct {
	CurrentVersion    string `json:"current_version"`
	LatestVersion     string `json:"latest_version"`
	UpdateAvailable   bool   `json:"update_available"`
	Applied           bool   `json:"applied"`
	TargetPath        string `json:"target_path"`
	BackupPath        string `json:"backup_path,omitempty"`
	SignatureVerified bool   `json:"signature_verified"`
	// MLDSAVerified is false when this binary doesn't require an ML-DSA
	// signature, even if the release carries one.
	MLDSAVerified    bool   `json:"mldsa_signature_verified"`
	SignatureSkipped bool   `json:"signature_skipped"`
	Asset            string `json:"asset,omitempty"`
}

// assetName returns the GoReleaser archive name for the given version/os/arch.
// version must have the leading "v" stripped but KEEP any pre-release suffix
// (e.g. "2.8.0-rc1"), because GoReleaser drops only the "v" in the archive name.
func assetName(version, goos, goarch string) string {
	ext := "tar.gz"
	if goos == "windows" {
		ext = "zip"
	}
	return fmt.Sprintf("%s_%s_%s_%s.%s", binaryName, version, goos, goarch, ext)
}

// fetchRelease retrieves the latest release or a specific tag.
func (o *Options) fetchRelease(ctx context.Context) (*release, error) {
	if o.TargetVersion == "" && cliutil.IsPreviewVersion(o.CurrentVersion) {
		return o.fetchNewestForPreview(ctx)
	}
	if !cliutil.IsPreviewVersion(o.CurrentVersion) && cliutil.IsPreviewVersion(o.TargetVersion) {
		// The signing keys refuse this switch anyway. Say so before any request or question.
		return nil, fmt.Errorf("%w: %s is a Preview, a test build. This install can't switch to it, and nothing was changed. "+
			"To try it, install it separately: %s", ErrPreviewNotAllowed, o.TargetVersion, previewGuideURL)
	}
	var url string
	if o.TargetVersion == "" {
		url = fmt.Sprintf("%s/repos/%s/%s/releases/latest", o.APIBase, repoOwner, repoName)
	} else {
		// PathEscape the tag: --version is runtime input and valid Git tags can
		// contain "/" and other reserved path characters.
		url = fmt.Sprintf("%s/repos/%s/%s/releases/tags/%s", o.APIBase, repoOwner, repoName, neturl.PathEscape(o.TargetVersion))
	}
	body, err := o.httpGet(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("fetching release metadata: %w", err)
	}
	var rel release
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("parsing release metadata: %w", err)
	}
	if rel.TagName == "" {
		return nil, errors.New("release metadata missing tag_name")
	}
	if !cliutil.IsProductReleaseTag(rel.TagName) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidReleaseTag, rel.TagName)
	}
	if o.TargetVersion != "" && rel.TagName != o.TargetVersion {
		return nil, fmt.Errorf("%w: asked for %q, got %q", ErrInvalidReleaseTag, o.TargetVersion, rel.TagName)
	}
	if !cliutil.IsPreviewVersion(o.CurrentVersion) && cliutil.IsPreviewVersion(rel.TagName) {
		return nil, fmt.Errorf("%w: %q is a Preview release", ErrInvalidReleaseTag, rel.TagName)
	}
	return &rel, nil
}

// fetchNewestForPreview returns the newest release a Preview build may move to:
// a newer Preview, or the Stable release that has caught up with it. GitHub's
// "latest" endpoint never names a prerelease, so the newest page of the list is
// read too. "latest" still finds the Stable release if that page misses it.
// Release candidates and the repository's other tags are not Previews and are
// skipped. The list only chooses a tag; the chosen release still has to pass
// every signature and checksum check.
func (o *Options) fetchNewestForPreview(ctx context.Context) (*release, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=%d", o.APIBase, repoOwner, repoName, releasePageSize)
	body, err := o.httpGet(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("fetching the release list: %w", err)
	}
	var rels []release
	if err := json.Unmarshal(body, &rels); err != nil {
		return nil, fmt.Errorf("parsing the release list: %w", err)
	}
	latestURL := fmt.Sprintf("%s/repos/%s/%s/releases/latest", o.APIBase, repoOwner, repoName)
	body, err = o.httpGet(ctx, latestURL)
	if err != nil {
		return nil, fmt.Errorf("fetching release metadata: %w", err)
	}
	var latest release
	if err := json.Unmarshal(body, &latest); err != nil {
		return nil, fmt.Errorf("parsing release metadata: %w", err)
	}
	rels = append(rels, latest)
	var newest *release
	for i := range rels {
		rel := &rels[i]
		if rel.Draft || !cliutil.IsProductReleaseTag(rel.TagName) {
			continue
		}
		if strings.Contains(rel.TagName, "-") && !cliutil.IsPreviewVersion(rel.TagName) {
			continue
		}
		if newest == nil || isNewer(newest.TagName, rel.TagName) {
			newest = rel
		}
	}
	if newest == nil {
		return nil, fmt.Errorf("%w: GitHub lists no Preview or Stable release", ErrInvalidReleaseTag)
	}
	return newest, nil
}

// httpGet performs a bounded GET with context.
func (o *Options) httpGet(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Accept", "application/octet-stream, application/json")
	resp, err := o.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP GET %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP GET %s: status %d", url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownloadBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}
	if int64(len(data)) > maxDownloadBytes {
		return nil, fmt.Errorf("response from %s exceeds %d byte limit", url, int64(maxDownloadBytes))
	}
	return data, nil
}

// assetURL finds the download URL for the named asset in a release.
func assetURL(rel *release, name string) (string, error) {
	for _, a := range rel.Assets {
		if a.Name == name {
			return a.URL, nil
		}
	}
	return "", fmt.Errorf("%w: %s", ErrAssetNotFound, name)
}
