
#!/usr/bin/env bash
set -euo pipefail

mode="${1:?Specify sca, image or config}"

case "$mode" in
    sca|image|config) ;;
    *) echo "Unsupported scanner: $mode"; exit 1 ;;
esac

SCANNER_IMAGE="aquasec/trivy@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c"

DB_REF="ghcr.io/aquasecurity/trivy-db@sha256:a6d903fc4767c9032bae019c0486efd238f8c3eeec1a0cf9319e20048159c43a"

DB_SHA256="432099b4d195ac132386e795b2acacece2e47a31019bdc32c72c7674192464d7"

SEVERITIES="UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL"

workspace="${GITHUB_WORKSPACE:?GITHUB_WORKSPACE is required}"
work="$(mktemp -d "$RUNNER_TEMP/trivy-${mode}.XXXXXX")"

mkdir -p "$work/cache" "$work/out"

report="$workspace/trivy-${mode}-results.json"
evidence="$workspace/trivy-${mode}-evidence"

rm -f "$report"

echo "Preparing Trivy $mode scanner"

docker pull --platform linux/amd64 "$SCANNER_IMAGE"

docker image inspect "$SCANNER_IMAGE" \
    --format '{{json .RepoDigests}}' \
    > "$work/out/scanner-image.json"

printf '%s\n' "$SCANNER_IMAGE" \
    > "$work/out/scanner-reference.txt"

# Common Docker execution options.
docker_args=(
    --rm
    --platform linux/amd64
    --pull never
    --mount "type=bind,source=$work,target=/lab"
)

# Offline execution for the actual scans.
scan_args=(
    "${docker_args[@]}"
    --network none
    --mount "type=bind,source=$workspace,target=/src,readonly"
    --workdir /src
)

verify_database() {
    local actual_hash

    actual_hash="$(sudo sha256sum "$work/cache/db/trivy.db" | awk '{print $1}')"

    if [[ "$actual_hash" != "$DB_SHA256" ]]; then
        echo "Vulnerability database checksum mismatch"
        echo "Expected: $DB_SHA256"
        echo "Actual:   $actual_hash"
        exit 1
    fi

    echo "Vulnerability database checksum verified"
}

# SCA and image scanning use the same fixed database.
if [[ "$mode" != "config" ]]; then

    docker run "${docker_args[@]}" \
        "$SCANNER_IMAGE" \
        --cache-dir /lab/cache \
        image \
        --download-db-only \
        --db-repository "$DB_REF" \
        --skip-version-check

    verify_database

    printf '%s\n' "$DB_REF" \
        > "$work/out/db-reference.txt"

    printf '%s\n' "$DB_SHA256" \
        > "$work/out/db-sha256.txt"

    sudo cat "$work/cache/db/metadata.json" \
        > "$work/out/db-metadata.json"

fi

case "$mode" in

    sca)
        echo "Scanning declared application dependencies"

        docker run "${scan_args[@]}" \
            "$SCANNER_IMAGE" \
            --cache-dir /lab/cache \
            fs \
            --scanners vuln \
            --pkg-types library \
            --severity "$SEVERITIES" \
            --skip-db-update \
            --skip-java-db-update \
            --skip-version-check \
            --offline-scan \
            --list-all-pkgs \
            --format json \
            --output /lab/out/report.json \
            --exit-code 0 \
            .
        ;;

    image)
        image_ref="${2:?Application image reference is required}"

        echo "Recording application image identity"

        docker image inspect "$image_ref" \
            > "$work/out/image-inspect.json"

        docker save \
            --output "$work/image.tar" \
            "$image_ref"

        echo "Scanning application image archive"

        docker run "${scan_args[@]}" \
            "$SCANNER_IMAGE" \
            --cache-dir /lab/cache \
            image \
            --input /lab/image.tar \
            --scanners vuln \
            --pkg-types os,library \
            --severity "$SEVERITIES" \
            --ignore-unfixed=false \
            --skip-db-update \
            --skip-java-db-update \
            --skip-version-check \
            --offline-scan \
            --list-all-pkgs \
            --format json \
            --output /lab/out/report.json \
            --exit-code 0

        echo "Generating CycloneDX SBOM"

        docker run "${scan_args[@]}" \
            "$SCANNER_IMAGE" \
            convert \
            --format cyclonedx \
            --output /lab/out/image-sbom.cdx.json \
            /lab/out/report.json
        ;;

    config)
        echo "Scanning configuration using embedded checks"

        docker run "${scan_args[@]}" \
            "$SCANNER_IMAGE" \
            --cache-dir /lab/cache \
            config \
            --skip-check-update \
            --skip-version-check \
            --include-non-failures \
            --severity "$SEVERITIES" \
            --format json \
            --output /lab/out/config-full-report.json \
            --exit-code 0 \
            .

        printf '%s\n' "embedded" \
            > "$work/out/checks-source.txt"
        ;;

esac

# Ensure the runner can access files created by the container.
sudo chown -R "$(id -u):$(id -g)" "$work/out"

# Preserve complete configuration evidence, but only pass
# failed checks to the existing security gate.
if [[ "$mode" == "config" ]]; then

    jq -e '
        (.Results | type == "array") and
        any(.Results[]; .Target == "Dockerfile") and
        any(.Results[]; .Target == "security/zap/Dockerfile")
    ' "$work/out/config-full-report.json" > /dev/null

    jq '
        .Results |= map(
            .Misconfigurations = (
                (.Misconfigurations // [])
                | map(select(.Status == "FAIL"))
            )
        )
    ' "$work/out/config-full-report.json" \
        > "$work/out/report.json"

else
    # Confirm that scanning did not modify the database.
    verify_database
fi

echo "Validating scanner report"

test -s "$work/out/report.json"

jq -e '
    .SchemaVersion == 2 and
    .Trivy.Version == "0.76.1" and
    (.Results | type == "array" and length > 0)
' "$work/out/report.json" > /dev/null

if [[ "$mode" == "sca" ]]; then

    jq -e '
        any(.Results[];
            .Target == "requirements.txt" and
            (.Packages | type == "array" and length > 0)
        )
    ' "$work/out/report.json" > /dev/null

elif [[ "$mode" == "image" ]]; then

    jq -e '
        any(.Results[]; .Class == "os-pkgs") and
        any(.Results[]; .Class == "lang-pkgs")
    ' "$work/out/report.json" > /dev/null

    jq -e --slurpfile inspection "$work/out/image-inspect.json" '
        .Metadata.DiffIDs == $inspection[0][0].RootFS.Layers
    ' "$work/out/report.json" > /dev/null

    jq -e '
        .bomFormat == "CycloneDX" and
        (.components | type == "array" and length > 0)
    ' "$work/out/image-sbom.cdx.json" > /dev/null

    echo "Image layer identity and SBOM verified"

fi

# Publish validated report and supporting evidence.
mkdir -p "$evidence"

cp "$work/out/report.json" "$report"
cp "$work/out/"* "$evidence/"

echo "Trivy $mode completed successfully"
echo "Report: $report"
echo "Evidence: $evidence"
