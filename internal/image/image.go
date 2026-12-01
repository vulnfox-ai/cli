// Package image builds the package inventory of a container image with Syft, locally: the image
// never leaves the machine, only the package URLs go to the VulnFox API.
package image

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	// SQLite driver for the RPM database of RHEL 9+ and UBI images (as in Syft's own binary).
	_ "modernc.org/sqlite"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/format"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/sbom"
)

// schemes are the source hints accepted as a prefix, like Syft's CLI ("registry:alpine:3.20").
var schemes = []string{
	"docker", "podman", "containerd", "registry", "docker-archive", "oci-archive", "oci-dir",
	"singularity", "dir", "file",
}

// Inventory is what was found in an image.
type Inventory struct {
	Ref    string
	Distro string   // e.g. "debian 12", "" if unknown
	PURLs  []string // unique package URLs with versions
	sbom   *sbom.SBOM
}

// Catalog reads ref (docker:…, podman:…, registry:…, docker-archive:file.tar, oci-archive:…,
// or a plain reference tried against the local daemons and then the registry) and catalogs it.
func Catalog(ctx context.Context, ref, platform string) (*Inventory, error) {
	cfg := syft.DefaultGetSourceConfig()
	if platform != "" {
		p, err := image.NewPlatform(platform)
		if err != nil {
			return nil, fmt.Errorf("--platform %q: %w", platform, err)
		}
		cfg = cfg.WithPlatform(p)
	}
	input := ref
	if scheme, rest, ok := strings.Cut(ref, ":"); ok && slices.Contains(schemes, strings.ToLower(scheme)) {
		cfg = cfg.WithSources(strings.ToLower(scheme))
		input = rest
	}
	src, err := syft.GetSource(ctx, input, cfg)
	if err != nil {
		return nil, fmt.Errorf("could not read image %s: %w", ref, err)
	}
	defer func() { _ = src.Close() }()
	s, err := syft.CreateSBOM(ctx, src, syft.DefaultCreateSBOMConfig())
	if err != nil {
		return nil, fmt.Errorf("cataloging %s: %w", ref, err)
	}
	inv := &Inventory{Ref: ref, sbom: s}
	if d := s.Artifacts.LinuxDistribution; d != nil {
		inv.Distro = strings.TrimSpace(d.ID + " " + d.VersionID)
	}
	seen := map[string]bool{}
	for p := range s.Artifacts.Packages.Enumerate() {
		if p.PURL != "" && !seen[p.PURL] && strings.Contains(p.PURL, "@") {
			seen[p.PURL] = true
			inv.PURLs = append(inv.PURLs, p.PURL)
		}
	}
	slices.Sort(inv.PURLs)
	return inv, nil
}

// WriteCycloneDX writes the inventory as a CycloneDX JSON SBOM.
func (i *Inventory) WriteCycloneDX(w io.Writer) error {
	if i.sbom == nil {
		return fmt.Errorf("no SBOM for %s", i.Ref)
	}
	enc, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.DefaultEncoderConfig())
	if err != nil {
		return err
	}
	b, err := format.Encode(*i.sbom, enc)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
