#!/usr/bin/env bash
# Puts the <script> build of a published @authxi/js on https://cdn.authxi.com. The release workflow runs it after
# publishing a new @authxi/js:
#
#   CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ACCOUNT_ID=... scripts/cdn.sh [VERSION]
#
# VERSION defaults to packages/js/package.json. CLOUDFLARE_ZONE is optional (default authxi.com). The token needs
# Account: Workers R2 Storage Edit, and Zone: Read on the zone to connect the custom domain. Needs node, npm, curl and
# openssl; wrangler runs through npx.
#
# The files come from the published npm tarball, so the CDN serves exactly what npm has:
#   authxi@VERSION.js, .map   immutable, cached for a year (pin this one, with SRI)
#   authxi.js, .map           the latest release, cached for 5 minutes
#
# Safe to run again. The public bucket, its CORS rule and the custom domain are made or kept. A versioned file that is
# already there is left alone, and one with different contents stops the script: published versions never change.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PACKAGE="@authxi/js"
ZONE="${CLOUDFLARE_ZONE:-authxi.com}"
CDN_BUCKET="authxi-cdn"
CDN_HOST="cdn.$ZONE"
WRANGLER_VERSION="${WRANGLER_VERSION:-4.166.0}"
JS_TYPE="text/javascript; charset=utf-8"
MAP_TYPE="application/json; charset=utf-8"
IMMUTABLE="public, max-age=31536000, immutable"
SHORT="public, max-age=300"

VERSION="${1:-}"
if [ -z "$VERSION" ]; then
	[ -f "$ROOT/packages/js/package.json" ] || { echo "Usage: scripts/cdn.sh VERSION" >&2; exit 1; }
	VERSION="$(node -p "require('$ROOT/packages/js/package.json').version")"
fi

missing=""
[ -n "${CLOUDFLARE_API_TOKEN:-}" ] || missing="$missing CLOUDFLARE_API_TOKEN"
[ -n "${CLOUDFLARE_ACCOUNT_ID:-}" ] || missing="$missing CLOUDFLARE_ACCOUNT_ID"
[ -z "$missing" ] || { echo "Set$missing in the environment." >&2; exit 1; }
export CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID

WORK_TMP="$(umask 077 && mktemp -d)"
trap 'rm -rf "$WORK_TMP"' EXIT

# wrangler, pinned, run outside the repository so it doesn't pick up a config by accident.
wr() {
	(cd "$WORK_TMP" && npx --yes "wrangler@$WRANGLER_VERSION" "$@")
}

zone_id() { # the zone's id, or nothing (the token needs Zone: Read)
	curl -fsS "https://api.cloudflare.com/client/v4/zones?name=$ZONE" -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" 2>/dev/null |
		node -e 'let s="";process.stdin.on("data",(d)=>(s+=d)).on("end",()=>{try{const r=JSON.parse(s).result||[];console.log(r[0]?r[0].id:"")}catch{console.log("")}})' ||
		true
}

echo "› $PACKAGE@$VERSION from npm"
# Right after a publish the registry can take a minute to serve the new version.
for attempt in $(seq 1 12); do
	(cd "$WORK_TMP" && npm pack "$PACKAGE@$VERSION" --silent >/dev/null 2>&1) && break
	[ "$attempt" = 12 ] && { echo "$PACKAGE@$VERSION isn't on npm. Publish it first." >&2; exit 1; }
	sleep 10
done
mkdir "$WORK_TMP/package"
tar -xzf "$WORK_TMP"/authxi-js-*.tgz -C "$WORK_TMP/package" --strip-components 1
DIST="$WORK_TMP/package/dist/cdn"
[ -f "$DIST/authxi.js" ] && [ -f "$DIST/authxi.js.map" ] || { echo "$PACKAGE@$VERSION has no dist/cdn/authxi.js." >&2; exit 1; }

# The versioned copy points at its own versioned source map.
mkdir "$WORK_TMP/upload"
sed "s|^//# sourceMappingURL=authxi\.js\.map\$|//# sourceMappingURL=authxi@$VERSION.js.map|" "$DIST/authxi.js" >"$WORK_TMP/upload/authxi@$VERSION.js"
grep -q "sourceMappingURL=authxi@$VERSION.js.map" "$WORK_TMP/upload/authxi@$VERSION.js" ||
	{ echo "dist/cdn/authxi.js doesn't end with its sourceMappingURL comment." >&2; exit 1; }
cp "$DIST/authxi.js.map" "$WORK_TMP/upload/authxi@$VERSION.js.map"
cp "$DIST/authxi.js" "$DIST/authxi.js.map" "$WORK_TMP/upload/"

# authxi.js follows npm's `latest`: an older version or a prerelease only gets its versioned files.
LATEST=""
case "$VERSION" in
*-*) ;;
*)
	for _ in $(seq 1 12); do
		latest="$(npm view "$PACKAGE" dist-tags.latest 2>/dev/null || true)"
		[ "$latest" = "$VERSION" ] && { LATEST="$VERSION"; break; }
		# Older than npm's latest: done. Newer: the registry hasn't caught up yet.
		[ -n "$latest" ] && [ "$(printf '%s\n%s\n' "$VERSION" "$latest" | sort -V | tail -1)" = "$latest" ] && break
		sleep 10
	done
	;;
esac

echo "› bucket"
if wr r2 bucket info "$CDN_BUCKET" >/dev/null 2>&1; then
	echo "  $CDN_BUCKET exists"
else
	wr r2 bucket create "$CDN_BUCKET" >/dev/null && echo "  created $CDN_BUCKET"
fi
# Any site may load the script. A <script integrity=... crossorigin> fetch is a CORS request, so the response needs
# Access-Control-Allow-Origin.
printf '{"rules":[{"allowed":{"origins":["*"],"methods":["GET","HEAD"]},"maxAgeSeconds":86400}]}' >"$WORK_TMP/cors.json"
wr r2 bucket cors set "$CDN_BUCKET" --file "$WORK_TMP/cors.json" --force >/dev/null
echo "  set   CORS: GET and HEAD from any origin"
# Best effort: the files are uploaded either way.
if wr r2 bucket domain list "$CDN_BUCKET" 2>/dev/null | grep -q "$CDN_HOST"; then
	echo "  $CDN_HOST → $CDN_BUCKET"
else
	zone="$(zone_id)"
	if [ -n "$zone" ] && wr r2 bucket domain add "$CDN_BUCKET" --domain "$CDN_HOST" --zone-id "$zone" --min-tls 1.2 --force >/dev/null 2>&1; then
		echo "  connected $CDN_HOST to $CDN_BUCKET"
	else
		echo "  WARNING: couldn't connect $CDN_HOST to $CDN_BUCKET; do it in Cloudflare → R2 → $CDN_BUCKET → Settings → Custom domains" >&2
	fi
fi

put() { # KEY CONTENT_TYPE CACHE_CONTROL (the file is $WORK_TMP/upload/KEY)
	wr r2 object put "$CDN_BUCKET/$1" --file "$WORK_TMP/upload/$1" --remote --content-type "$2" --cache-control "$3" >/dev/null
}

echo "› files"
for key in "authxi@$VERSION.js" "authxi@$VERSION.js.map"; do
	case "$key" in *.map) type="$MAP_TYPE" ;; *) type="$JS_TYPE" ;; esac
	rm -f "$WORK_TMP/existing"
	if wr r2 object get "$CDN_BUCKET/$key" --remote --file "$WORK_TMP/existing" >/dev/null 2>&1 && [ -f "$WORK_TMP/existing" ]; then
		if cmp -s "$WORK_TMP/existing" "$WORK_TMP/upload/$key"; then
			echo "  same  $key"
		else
			echo "$key on $CDN_BUCKET differs from npm's $PACKAGE@$VERSION. Versioned files never change: release a new version." >&2
			exit 1
		fi
	else
		put "$key" "$type" "$IMMUTABLE"
		echo "  put   $key ($IMMUTABLE)"
	fi
done
if [ -n "$LATEST" ]; then
	put authxi.js "$JS_TYPE" "$SHORT"
	put authxi.js.map "$MAP_TYPE" "$SHORT"
	echo "  put   authxi.js, authxi.js.map ($SHORT)"
else
	echo "  skip  authxi.js: $VERSION isn't npm's latest"
fi

SRI="sha384-$(openssl dgst -sha384 -binary "$WORK_TMP/upload/authxi@$VERSION.js" | openssl base64 -A)"
TAG="<script src=\"https://$CDN_HOST/authxi@$VERSION.js\" integrity=\"$SRI\" crossorigin=\"anonymous\"></script>"
README="$ROOT/README.md"
if [ -f "$README" ] && grep -q "authxi@$VERSION.js\"" "$README" && ! grep -qF "$SRI" "$README"; then
	echo "  WARNING: README.md shows another integrity hash for authxi@$VERSION.js; use the one below" >&2
fi

echo "› smoke test"
# A new custom domain takes a few minutes to get its certificate.
ok=""
for _ in $(seq 1 12); do
	if curl -fsS --max-time 15 -o "$WORK_TMP/served.js" "https://$CDN_HOST/authxi@$VERSION.js" 2>/dev/null &&
		cmp -s "$WORK_TMP/served.js" "$WORK_TMP/upload/authxi@$VERSION.js"; then
		ok=1
		break
	fi
	sleep 10
done
if [ -n "$ok" ]; then
	echo "  ok    https://$CDN_HOST/authxi@$VERSION.js"
else
	echo "  WARNING: https://$CDN_HOST/authxi@$VERSION.js isn't served yet. Check the custom domain on $CDN_BUCKET." >&2
fi

echo "$TAG"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	printf '### %s@%s on the CDN\n\n```html\n%s\n```\n' "$PACKAGE" "$VERSION" "$TAG" >>"$GITHUB_STEP_SUMMARY"
fi
