#!/usr/bin/env bash
# Publishes the current commit: main and a tag on GitHub, multi-platform images
# on Docker Hub, and a release marked as latest with the binaries.
#
#   bash scripts/release.sh "What changed"     (or: make release NOTES="...")
#
# The version comes from internal/version/version.go and must be new. If a step
# fails, fix the cause and run it again: steps already done are repeated safely.
set -euo pipefail
cd "$(dirname "$0")/.."

REPO=patrickbrandao/dns-toolkit
HUB=tmsoftbrasil
NOTES="${1:-${NOTES:-}}"
VERSION="$(sed -n 's/^const Version = "\(.*\)"/\1/p' internal/version/version.go)"
TAG="v$VERSION"
PLATFORMS="linux/amd64,linux/arm64"
PROGRAMS="$(ls cmd)"
image() { [ "$1" = bundle ] && echo "$HUB/dns-toolkit" || echo "$HUB/$1"; }
die() { echo "error: $*" >&2; exit 1; }
step() { echo; echo "==> $*"; }

[ -n "$NOTES" ] || die 'describe the change: make release NOTES="..."'
[ "$(git branch --show-current)" = main ] || die "releases are made from main"
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "there are changes that are not committed"
# The binaries and the images are built from these folders on disk, not from git.
UNTRACKED="$(git ls-files --others --exclude-standard -- cmd internal)"
[ -z "$UNTRACKED" ] || die "add these files to git or move them away; they would enter the binaries:"$'\n'"$UNTRACKED"
UNTRACKED="$(git ls-files --others --exclude-standard)"
[ -z "$UNTRACKED" ] || printf 'warning: these files are not in git and will not be published:\n%s\n' "$UNTRACKED" >&2
gh auth status >/dev/null 2>&1 || die "run: gh auth login"
docker version >/dev/null 2>&1 || die "Docker is not running"
git fetch -q --tags origin
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && [ "$(git rev-list -n1 "$TAG")" != "$(git rev-parse HEAD)" ]; then
  die "$TAG already exists on another commit; raise the version in internal/version/version.go"
fi
git merge-base --is-ancestor origin/main HEAD 2>/dev/null || [ -z "$(git ls-remote origin main)" ] || die "origin/main has commits that are not here"

step "Checks"
[ -z "$(gofmt -l cmd internal scripts)" ] || die "run: make fmt"
# dns-mcp is a module of its own.
go vet ./...
go -C cmd/dns-mcp vet ./...
go test -count=1 ./... | grep -v 'no test files'
go -C cmd/dns-mcp test -count=1 ./...

step "Binaries"
DIST="$PWD/dist/$VERSION"
rm -rf "$DIST"
mkdir -p "$DIST"
for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  name="dns-toolkit_${VERSION}_${platform%/*}_${platform#*/}"
  mkdir "$DIST/$name"
  export CGO_ENABLED=0 GOOS="${platform%/*}" GOARCH="${platform#*/}"
  go build -trimpath -ldflags "-s -w" -o "$DIST/$name/" ./cmd/...
  go -C cmd/dns-mcp build -trimpath -ldflags "-s -w" -o "$DIST/$name/" .
  unset CGO_ENABLED GOOS GOARCH
  cp LICENSE NOTICE README.md cmd/dns-mcp/THIRD_PARTY.md "$DIST/$name/"
  COPYFILE_DISABLE=1 tar -C "$DIST" -czf "$DIST/$name.tar.gz" "$name"
  rm -rf "${DIST:?}/$name"
done
(cd "$DIST" && shasum -a 256 -- *.tar.gz > SHA256SUMS && cat SHA256SUMS)

# each runs a function for every image at the same time and stops on any failure.
each() {
  local p pid pids=""
  for p in $PROGRAMS bundle; do
    "$1" "$p" &
    pids="$pids $!"
  done
  for pid in $pids; do wait "$pid" || die "$1 failed; fix the cause and run this again"; done
}

step "Images for $PLATFORMS"
build_image() {
  local p="$1" arch out
  docker buildx build -q --platform "$PLATFORMS" --target "$p" \
    --label "org.opencontainers.image.version=$VERSION" \
    --label "org.opencontainers.image.revision=$(git rev-parse HEAD)" \
    -t "$(image "$p"):$VERSION" -t "$(image "$p"):latest" . >/dev/null
  for arch in amd64 arm64; do
    out="$(docker run --rm --platform "linux/$arch" "$(image "$p"):$VERSION" $([ "$p" = bundle ] && echo dns-compare) -version)"
    case "$out" in *" $VERSION"*) ;; *) die "$p on $arch says: $out" ;; esac
  done
  echo "ok $(image "$p"):$VERSION"
}
each build_image

step "GitHub: main and $TAG"
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null || git tag -a "$TAG" -m "$TAG"
git push origin main "$TAG"

step "Docker Hub"
# latest is moved on the server: a "make docker" at the same time changes the local tag.
push_image() {
  docker push -q "$(image "$1"):$VERSION" &&
    docker buildx imagetools create -t "$(image "$1"):latest" "$(image "$1"):$VERSION" >/dev/null 2>&1
}
each push_image

step "Release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  gh release upload "$TAG" -R "$REPO" --clobber "$DIST"/*
  gh release edit "$TAG" -R "$REPO" --latest --notes "$NOTES"
else
  gh release create "$TAG" -R "$REPO" --verify-tag --latest --title "$TAG" --notes "$NOTES" "$DIST"/*
fi
