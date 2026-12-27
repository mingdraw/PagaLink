# Embedded in the installed desktop. Only its pipe can authorize installation.
set -eu
work=$1
parent=$2
case "$work" in /*/.pagalink-update-*.noindex) ;; *) exit 1 ;; esac
root=$3
case "$root" in
    PagaLink.app) exe=Contents/MacOS/PagaLink ;;
    PagaLink-Linux-amd64|PagaLink-Linux-arm64) exe=PagaLink ;;
    *) exit 1 ;;
esac
target=${work%/*}/$root
new="$work/$root"
old="$work/previous"
[ -d "$target" ] && [ -d "$new" ] && [ ! -e "$old" ] || exit 1
cd /
: > "$work/ready"
IFS= read -r action && [ "$action" = install ] || exit 0
attempt=0
while kill -0 "$parent" 2>/dev/null; do
    attempt=$((attempt + 1))
    [ "$attempt" -le 600 ] || exit 1
    /bin/sleep 0.1
done

restore() {
    if [ -d "$old" ]; then
        if [ -e "$target" ]; then /bin/mv "$target" "$new" || exit 1; fi
        /bin/mv "$old" "$target" || exit 1
    fi
    PAGALINK_ROLLED_BACK=1 "$target/$exe" </dev/null >/dev/null 2>&1 &
    exit 1
}

# Never elevate or run a script extracted from the downloaded archive.
if [ "$root" = PagaLink.app ]; then
    /usr/bin/codesign --verify --deep --strict "$new" || restore
fi
/bin/mv "$target" "$old" || restore
/bin/mv "$new" "$target" || restore
PAGALINK_UPDATE_LAUNCH=${work##*/} "$target/$exe" </dev/null >/dev/null 2>&1 &
child=$!
attempt=0
while [ ! -f "$work/launched" ]; do
    kill -0 "$child" 2>/dev/null || { [ -f "$work/launched" ] && break; restore; }
    attempt=$((attempt + 1))
    # Do not replace files under a live but slow application. Preserve the backup.
    [ "$attempt" -le 600 ] || exit 1
    /bin/sleep 0.1
done
/bin/rm -rf "$old"
/bin/rm -f "$work/ready" "$work/launched"
/bin/rmdir "$work"
