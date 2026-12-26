package handler

import (
	"context"
	"net/http"

	"github.com/violetaini/relaydock-agent/internal/probehttp"
)

func shouldUsePortableSelfUpgrade() bool {
	return probehttp.ShouldUsePortableSelfUpgrade()
}

func normalizePortableProxyBase(raw string) string {
	return probehttp.NormalizePortableProxyBase(raw)
}

func portableMetadataMirrors() []string {
	return probehttp.PortableMetadataMirrors()
}

func resolveAgentUpgradeReleaseFromAtom(ctx context.Context, client *http.Client, feedURL, currentVersion string) (string, error) {
	return probehttp.ResolveAgentUpgradeReleaseFromAtom(ctx, client, feedURL, currentVersion)
}

func portableAssetName(goos, goarch, procCPUInfo string) (string, error) {
	return probehttp.PortableAssetName(goos, goarch, procCPUInfo)
}

func portableUpgradeDownloadURLs(baseURLs []string, releaseTag, asset string) []string {
	return probehttp.PortableUpgradeDownloadURLs(baseURLs, releaseTag, asset)
}

func defaultPortableReleaseMirrors() []string {
	return probehttp.DefaultPortableReleaseMirrors()
}

func installUpgradedExecutable(goos, selfPath, stagedPath string) error {
	return probehttp.InstallUpgradedExecutable(goos, selfPath, stagedPath)
}

func upgradeAsset(goos, goarch string, portable bool) (string, error) {
	return probehttp.UpgradeAsset(goos, goarch, portable)
}

func downloadSignedUpgrade(ctx context.Context, client *http.Client, urls []string, tmpBinPath string, emit func(string)) (int64, error) {
	return probehttp.DownloadSignedUpgrade(ctx, client, urls, tmpBinPath, emit)
}
