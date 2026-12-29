#!/usr/bin/env bash
# claude-umber-finch-check.sh  --  v1.1
#
# Read-only Linux checks for the "Umber Finch" device-inspection component that
# shipped in Claude Desktop builds between 15 and 28 December 2026.
#
# Background (from the public teardown of the desktop app):
#   - The component is an encrypted file, resources/umber-finch.bin
#     (AES-256-GCM, ~191-256 KB), unlocked by a key sent from Anthropic's
#     servers after login. JS-side references appear in app.asar through the
#     bridge function umberFinchAsk.
#   - Reported affected series: 19.28495.x, 19.39161.0-19.39161.7, 19.56994.x,
#     20.3155.0 and 20.3155.1. Removed in 19.39161.8 and 20.3155.2.
#     (20.5529.0 for Windows was also reported to contain it.)
#   - Runtime records land in the app data folder (~/.config/Claude on Linux);
#     the app logs a line containing "umber-finch" when it starts the module,
#     and "worker forked" for its other helper processes.
#
# What this script is: a first look at the artifacts those reports describe.
# It is not a forensic audit and cannot prove an absence of collection.
#
# This script only reads files. It makes no network requests, executes no app
# code, changes nothing, and needs no root.
#
# Exit status:
#   0  nothing found (component absent, no traces in records or logs)
#   2  component and/or runtime traces found
#   3  could not fully determine (expected files or logs were missing)
#   1  usage or internal error

set -uo pipefail

PROG=${0##*/}

VERBOSE=0
DO_FIND=1
CLAUDE_DIR=${CLAUDE_CONFIG_DIR:-${HOME}/.config/Claude}
SCAN_ROOTS=("/usr/lib" "/usr/local/lib" "/opt" "${HOME}/.local" "/var/lib/flatpak" "${HOME}/.local/share/flatpak")
EXTRA_ROOTS=()
ASARS=()
CLAUDE_ASARS=()
COMPONENTS=()
HITS=0
MISSING=0
PKG_SEEN=0

declare -A ASAR_SEEN=()
declare -A COMP_SEEN=()
declare -A STR_SCANNED=()

# Known-affected app.asar SHA-256 digests published by the LayoutXML
# umber-finch-check project (verified on macOS builds; a Linux build may hash
# differently, so treat a match as a strong signal and a miss as inconclusive).
KNOWN_HASHES=(
  0b9b6cd05c500d56c5bb2ac48a2fdbd3e13206d7e8577eb3d49cef2da717bea4:20.3155.1
  078c6bf89f18f7174b26f31be14d6e5671c6d6ffc8ff56f40f096a74af9126d2:19.56994.1
  02f2ab921bc767814b2783ba1282dc71460aeef02cc5bb8e1c53cb75e3c9fe72:19.39161.7
  8cc99938dbd1f247a3be4ba34b5f264b33d8656a12e4126a0ecfbd7fb454dee2:19.39161.4
  28ee00ba2a242701284fff21d22f100a1d3f464a3398310d058bd3ba7d784507:19.39161.1
  6239450fffb2a35dbaf8fb0980939da09f403fdaf211896263d9da17af4e0721:19.28495.1
)

if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  C_RED=$'\e[31m' C_YEL=$'\e[33m' C_GRN=$'\e[32m' C_BLU=$'\e[36m' C_BLD=$'\e[1m' C_RST=$'\e[0m'
else
  C_RED='' C_YEL='' C_GRN='' C_BLU='' C_BLD='' C_RST=''
fi

usage() {
  cat <<EOF
Usage: $PROG [options] [extra-scan-root ...]

Read-only checks on Linux for the "Umber Finch" component that shipped in
Claude Desktop builds between 15 and 28 December 2026.

Checks performed:
  1. Installed package version (dpkg / rpm / portage / flatpak)
  2. Encrypted component file (umber-finch*) and the strings 'umber-finch' and
     'umberFinchAsk' in the Claude app's resources (asar archives, helper
     binaries, scripts)
  3. Runtime records (~/.config/Claude/umber-finch*) and log lines
  4. Log coverage ("worker forked" helper starts) so an empty result means something

Options:
  -h, --help          Show this help
  -v, --verbose       Extra detail (digests, search roots, per-file results)
  --no-scan           Skip the filesystem search, use well-known paths only
  --claude-dir DIR    Claude data folder
                      (default: \$CLAUDE_CONFIG_DIR or \$HOME/.config/Claude)
  --root DIR          Additional filesystem root to search (repeatable)
  --                  End of options

Exit status:
  0  nothing found (component absent, no traces in records or logs)
  2  component and/or runtime traces found
  3  could not fully determine (expected files or logs were missing)
  1  usage or internal error
EOF
}

hdr() { printf '\n%s%s== %s ==%s\n' "$C_BLD" "$C_BLU" "$*" "$C_RST"; }
note() { printf '  %s[info]%s %s\n' "$C_BLU" "$C_RST" "$*"; }
ok() { printf '  %s[ OK ]%s %s\n' "$C_GRN" "$C_RST" "$*"; }
warn() { printf '  %s[warn]%s %s\n' "$C_YEL" "$C_RST" "$*"; }
hit() {
  HITS=$((HITS + 1))
  printf '  %s[HIT ]%s %s\n' "$C_RED" "$C_RST" "$*"
}
verbose() {
  ((VERBOSE)) && printf '  [ dbg] %s\n' "$*"
  return 0
}
die() {
  printf '%s: %s\n' "$PROG" "$*" >&2
  exit 1
}

add_asar() {
  [[ -f $1 ]] || return 0
  local rp
  rp=$(readlink -f -- "$1" 2>/dev/null) || return 0
  [[ -n $rp && -z ${ASAR_SEEN[$rp]:-} ]] || return 0
  ASAR_SEEN[$rp]=1
  ASARS+=("$rp")
  if [[ ${rp,,} == *claude* ]]; then
    CLAUDE_ASARS+=("$rp")
  fi
}

add_component() {
  [[ -e $1 ]] || return 0
  local rp
  rp=$(readlink -f -- "$1" 2>/dev/null) || rp=$1
  [[ -z ${COMP_SEEN[$rp]:-} ]] || return 0
  COMP_SEEN[$rp]=1
  COMPONENTS+=("$rp")
}

# --- argument parsing -------------------------------------------------------

while (($#)); do
  case $1 in
    -h | --help)
      usage
      exit 0
      ;;
    -v | --verbose) VERBOSE=1 ;;
    --no-scan) DO_FIND=0 ;;
    --claude-dir)
      shift
      (($#)) || die "--claude-dir needs a path"
      CLAUDE_DIR=$1
      ;;
    --root)
      shift
      (($#)) || die "--root needs a path"
      EXTRA_ROOTS+=("$1")
      ;;
    --)
      shift
      break
      ;;
    -*) die "unknown option: $1 (try --help)" ;;
    *) EXTRA_ROOTS+=("$1") ;;
  esac
  shift
done
(($#)) && EXTRA_ROOTS+=("$@")

# --- version helpers --------------------------------------------------------

# Returns 0 if the version string falls in one of the reported affected series.
is_affected_version() {
  local v=$1
  v=${v#*:}   # strip deb epoch
  v=${v%%-*}  # strip deb revision
  [[ $v =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]] || return 1
  local a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]}
  case "$a.$b" in
    19.28495 | 19.56994) return 0 ;;
    19.39161) ((c <= 7)) && return 0 ;;
    20.3155) ((c <= 1)) && return 0 ;;
  esac
  return 1
}

version_verdict() {
  local v=$1
  if is_affected_version "$v"; then
    warn "version $v is in a reported affected series (component shipped; does NOT mean it ran)"
  elif [[ $v == 20.5529.* ]]; then
    warn "version $v is reported (Windows build) to contain the module; check section 2"
  elif [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]]; then
    ok "version $v is not in the published affected list"
  else
    note "version $v uses non-upstream numbering (repackaged build); rely on section 2"
  fi
}

hash_verdict() {
  local sha=$1 entry
  for entry in "${KNOWN_HASHES[@]}"; do
    if [[ ${entry%%:*} == "$sha" ]]; then
      hit "app.asar digest matches known affected build ${entry##*:} (hash list from macOS builds)"
      return 0
    fi
  done
  verbose "digest not in the known-affected hash list"
  return 0
}

# Prints the installed Gentoo version for the bin package, if Portage is present.
portage_version() {
  local atom out
  command -v portageq >/dev/null 2>&1 || return 1
  for atom in app-misc/claude-desktop-bin net-im/claude-desktop-bin app-misc/claude-desktop; do
    if portageq has_version / "$atom" 2>/dev/null; then
      out=$(portageq best_version / "$atom" 2>/dev/null) || out=$atom
      printf '%s\n' "${out##*-}"
      return 0
    fi
  done
  if command -v eix >/dev/null 2>&1; then
    out=$(eix -I --format '<installedversions:NAMEVERSION>' app-misc/claude-desktop-bin 2>/dev/null) || out=''
    out=${out%%(*}
    [[ -n $out ]] && { printf '%s\n' "${out##*-}"; return 0; }
  fi
  return 1
}

# --- section 1: installed package --------------------------------------------

hdr "1. Installed package"

if command -v dpkg-query >/dev/null 2>&1; then
  if v=$(dpkg-query -W -f='${Version}' claude-desktop 2>/dev/null) && [[ -n $v ]]; then
    PKG_SEEN=1
    note "dpkg: claude-desktop $v"
    version_verdict "$v"
  fi
fi

if command -v rpm >/dev/null 2>&1; then
  if v=$(rpm -q --qf '%{VERSION}' claude-desktop 2>/dev/null) && [[ -n $v && $v != *"not installed"* ]]; then
    PKG_SEEN=1
    note "rpm: claude-desktop $v"
    version_verdict "$v"
  fi
fi

if v=$(portage_version); then
  PKG_SEEN=1
  note "portage: $v"
  version_verdict "$v"
fi

if command -v flatpak >/dev/null 2>&1; then
  while IFS=$'\t' read -r app fver; do
    [[ -z $app ]] && continue
    PKG_SEEN=1
    note "flatpak: $app ${fver:-(no version)}"
    [[ -n $fver ]] && version_verdict "$fver"
  done < <(flatpak list --app --columns=application,version 2>/dev/null | grep -i claude || true)
fi

if command -v claude-desktop >/dev/null 2>&1; then
  note "launcher: $(command -v claude-desktop)"
fi

if ((PKG_SEEN == 0)); then
  note "no claude-desktop package found via dpkg/rpm/portage/flatpak (may be an extracted or repackaged build)"
fi

# --- section 2: application files --------------------------------------------

hdr "2. Application files"

STATIC_RES=(
  /usr/lib/claude-desktop/resources
  /usr/lib/claude-desktop/node_modules/electron/dist/resources
  /opt/claude-desktop/resources
  /opt/Claude/resources
  "${HOME}/.local/lib/claude-desktop/resources"
  "${HOME}/.local/lib/claude-desktop/node_modules/electron/dist/resources"
)

for d in "${STATIC_RES[@]}"; do
  add_asar "$d/app.asar"
  for f in "$d"/umber-finch* "$d"/umber*; do
    [[ -e $f ]] && add_component "$f"
  done
done

if ((DO_FIND)); then
  roots=("${SCAN_ROOTS[@]}" "${EXTRA_ROOTS[@]}")
  verbose "searching: ${roots[*]}"
  while IFS= read -r -d '' f; do
    case ${f##*/} in
      *.asar) add_asar "$f" ;;
      umber-finch* | umber_finch*) add_component "$f" ;;
    esac
  done < <(find -L "${roots[@]}" -maxdepth 8 \( -name '*.asar' -o -name 'umber-finch*' -o -name 'umber_finch*' \) -print0 2>/dev/null || true)
fi

for asar in "${ASARS[@]}"; do
  rdir=${asar%/app.asar}
  for f in "$rdir"/umber*; do
    [[ -e $f ]] && add_component "$f"
  done
done

if ((${#CLAUDE_ASARS[@]})); then
  for asar in "${CLAUDE_ASARS[@]}"; do
    note "Claude app.asar: $asar"
    sha=$(sha256sum -- "$asar" | awk '{print $1}')
    verbose "sha256: $sha"
    hash_verdict "$sha"
  done
else
  warn "no Claude app.asar found in the scanned locations"
  MISSING=$((MISSING + 1))
fi

# String scan: every regular file in the Claude resources directory (asar
# archives, helper binaries, scripts), skipping the Cowork guest image and
# locale/pak files, and anything pathologically large.
scan_strings() {
  local f=$1 rp n1 n2
  [[ -f $f ]] || return 0
  rp=$(readlink -f -- "$f" 2>/dev/null) || rp=$f
  [[ -z ${STR_SCANNED[$rp]:-} ]] || return 0
  STR_SCANNED[$rp]=1
  n1=$(grep -a -c -e 'umber-finch' -- "$rp" 2>/dev/null || true)
  n2=$(grep -a -c -e 'umberFinchAsk' -- "$rp" 2>/dev/null || true)
  n1=${n1:-0}
  n2=${n2:-0}
  if ((n1 + n2 > 0)); then
    hit "${rp##*/}: 'umber-finch' $n1, 'umberFinchAsk' $n2 matching line(s) -- $rp"
  else
    verbose "${rp##*/}: 0 matches"
  fi
}

if ((${#CLAUDE_ASARS[@]})); then
  declare -A RES_DIRS=()
  for asar in "${CLAUDE_ASARS[@]}"; do
    RES_DIRS[${asar%/app.asar}]=1
  done
  for rdir in "${!RES_DIRS[@]}"; do
    verbose "scanning strings under $rdir"
    while IFS= read -r -d '' f; do
      case ${f##*/} in
        *.img | *.pak) continue ;;
      esac
      scan_strings "$f"
    done < <(find -L "$rdir" -maxdepth 3 -type f -size -128M -print0 2>/dev/null || true)
    # the app directory's own binary sits one level up from resources/
    parent=${rdir%/resources}
    [[ -f $parent/claude-desktop ]] && scan_strings "$parent/claude-desktop"
  done
  ok "string scan above is clean if no [HIT] line appeared"
else
  warn "skipped string scan (no Claude app.asar found)"
fi

if ((${#ASARS[@]} - ${#CLAUDE_ASARS[@]} > 0)); then
  verbose "$((${#ASARS[@]} - ${#CLAUDE_ASARS[@]})) other Electron app.asar file(s) found and ignored (not Claude)"
fi

if ((${#COMPONENTS[@]})); then
  for f in "${COMPONENTS[@]}"; do
    hit "component file present: $f ($(stat -c '%s bytes, modified %y' -- "$f" 2>/dev/null || echo 'stat failed'))"
  done
else
  ok "no umber-finch* file in scanned locations"
fi

# --- section 3: runtime records and logs ------------------------------------

hdr "3. Runtime records and logs ($CLAUDE_DIR)"

if [[ ! -d $CLAUDE_DIR ]]; then
  warn "data folder not found: $CLAUDE_DIR"
  if [[ -d ${HOME}/.claude ]]; then
    note "~/.claude exists (Claude Code CLI); reports say the CLI has no Umber Finch component"
  fi
  MISSING=$((MISSING + 1))
else
  mapfile -t trace_files < <(find "$CLAUDE_DIR" -maxdepth 2 -name 'umber-finch*' -print 2>/dev/null | sort)
  if ((${#trace_files[@]})); then
    for f in "${trace_files[@]}"; do
      hit "runtime record present: $f ($(stat -c '%s bytes, modified %y' -- "$f" 2>/dev/null || echo 'stat failed'))"
    done
  else
    ok "no umber-finch* record files in the data folder"
  fi

  mapfile -t logs < <(find "$CLAUDE_DIR/logs" -maxdepth 1 -name 'main*.log' -print 2>/dev/null | sort)
  if ((${#logs[@]})); then
    for log in "${logs[@]}"; do
      matches=$(grep -c -e 'umber-finch' -- "$log" 2>/dev/null || true)
      forks=$(grep -c -e 'worker forked' -- "$log" 2>/dev/null || true)
      matches=${matches:-0}
      forks=${forks:-0}
      note "$(basename "$log"): $matches umber-finch line(s), $forks helper start(s), last modified $(stat -c '%y' -- "$log" 2>/dev/null)"
      if ((matches > 0)); then
        hit "log lines mentioning umber-finch in $log:"
        grep -n -e 'umber-finch' -- "$log" | head -n 20 | sed 's/^/         /'
      fi
      if ((forks == 0)); then
        warn "no 'worker forked' lines in $(basename "$log"): an empty umber-finch result is NOT meaningful for this log"
      fi
    done
  else
    warn "no main*.log found under $CLAUDE_DIR/logs"
    MISSING=$((MISSING + 1))
  fi
fi

# --- summary ----------------------------------------------------------------

hdr "Summary"
if ((HITS > 0)); then
  printf '  %sResult: component and/or runtime traces found (%d hit(s)).%s\n' "$C_RED" "$HITS" "$C_RST"
  printf '  See the [HIT] lines above. Presence of the encrypted component does not prove it ran.\n'
  exit 2
elif ((MISSING > 0)); then
  printf '  %sResult: could not fully determine.%s\n' "$C_YEL" "$C_RST"
  printf '  Nothing matched, but %d expected file(s)/folder(s) were missing, so a clean result is not conclusive.\n' "$MISSING"
  exit 3
else
  printf '  %sResult: nothing found.%s No component, no records, no log lines.\n' "$C_GRN" "$C_RST"
  exit 0
fi
