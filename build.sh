#!/usr/bin/env bash
set -euo pipefail

flash=false
clean=false
no_sync=false

usage() {
    printf 'Usage: %s [-Flash] [-Clean] [-NoSync]\n' "${0##*/}" >&2
}

for arg in "$@"; do
    case "$arg" in
        -Flash) flash=true ;;
        -Clean) clean=true ;;
        -NoSync) no_sync=true ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage
            printf 'Unknown option: %s\n' "$arg" >&2
            exit 2
            ;;
    esac
done

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
shared="$root/_shared/emv_lib"
app_dir="$root/emv_reader"
app_name=emv_reader
shared_files=(ber_tlv.c ber_tlv.h emv_apdu.c emv_apdu.h)

if [[ ! -d "$app_dir" ]]; then
    printf 'App directory not found: %s\n' "$app_dir" >&2
    exit 1
fi

sync_shared() {
    [[ "$no_sync" == true ]] && return 0
    if [[ ! -d "$shared" ]]; then
        printf 'Shared source directory not found: %s\n' "$shared" >&2
        return 1
    fi

    local file name keep
    for file in "$shared"/*; do
        [[ -f "$file" ]] || continue
        name=${file##*/}
        keep=false
        for expected in "${shared_files[@]}"; do
            if [[ "$name" == "$expected" ]]; then
                keep=true
                break
            fi
        done
        if [[ "$keep" == false && -e "$app_dir/$name" ]]; then
            rm -f -- "$app_dir/$name"
        fi
    done

    for file in "${shared_files[@]}"; do
        if [[ ! -f "$shared/$file" ]]; then
            printf 'Shared source file not found: %s\n' "$shared/$file" >&2
            return 1
        fi
        cp -f -- "$shared/$file" "$app_dir/"
    done
}

printf '\n==> %s\n' "$app_name"
sync_shared
cd -- "$app_dir"

if [[ "$clean" == true ]]; then
    ufbt -c >/dev/null
fi

if [[ "$flash" == true ]]; then
    if lines=$(ufbt launch 2>&1); then
        rc=0
    else
        rc=$?
    fi
else
    if lines=$(ufbt 2>&1); then
        rc=0
    else
        rc=$?
    fi
fi
printf '%s\n' "$lines"

if [[ "$flash" == true ]]; then
    install_ok=false
    close_blocked=false
    [[ "$lines" == *'100%, chunk'* ]] && install_ok=true
    [[ "$lines" == *'has to be closed manually'* ]] && close_blocked=true
    if (( rc != 0 )) && ! { [[ "$install_ok" == true ]] && [[ "$close_blocked" == true ]]; }; then
        printf 'ufbt launch failed (exit %d)\n' "$rc" >&2
        exit "$rc"
    fi
    if [[ "$close_blocked" == true ]]; then
        printf '    NOTE: install OK; back out of running app on Flipper to use new build\n'
    fi
elif (( rc != 0 )); then
    printf 'ufbt failed (exit %d)\n' "$rc" >&2
    exit "$rc"
fi

fap="$app_dir/dist/$app_name.fap"
if [[ -f "$fap" ]]; then
    size=$(wc -c < "$fap" | tr -d '[:space:]')
    printf '    OK  %s (%s bytes)\n' "$fap" "$size"
    mkdir -p -- "$root/dist" "$root/releases"
    cp -f -- "$fap" "$root/dist/$app_name.fap"
    cp -f -- "$fap" "$root/releases/$app_name.fap"
    printf '    Staged in dist/ and releases/\n'
fi

printf '\nDone.\n'
