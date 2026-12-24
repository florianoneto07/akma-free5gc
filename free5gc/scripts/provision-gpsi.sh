#!/usr/bin/env bash
# Give a subscriber its GPSIs in the UDR of free5GC, or take them away. Runs
# on the free5GC host (needs mongosh).
#
# Usage: provision-gpsi.sh <supi> [--msisdn msisdn-<digits>] [--extid extid-<id>@<domain>]...
#                          [--af <AF_ID>=<GPSI>]... [--allowed-af <AF_ID>]...
#        provision-gpsi.sh <supi> --remove
#        provision-gpsi.sh <supi> --delete
#
# Writes the identity data of TS 29.505 table 5.4.2.7-1 in the document of
# <supi> in subscriptionData.identityData (MongoDB database "free5gc"), which
# the UDR, with the patch udr/0003, returns to the UDM for the identifier
# translation (TS 29.503 cl. 5.2.2.2.10):
#   gpsi          the MSISDN (TS 23.003 cl. 3.3), the field the web console
#                 writes; only with --msisdn, otherwise left as it is;
#   gpsiList      the External Identifiers (TS 23.003 cl. 19.7.2);
#   afIdGpsis     the GPSI for an AF, by AF_ID, the "af-id" that the AAnF and
#                 the NEF send to the UDM;
#   allowedAfIds  the AFs that may have the identifiers of the UE translated;
#                 without it, any AF may.
# Each run replaces gpsiList, afIdGpsis and allowedAfIds; the options not given
# are removed. The web console keeps them when it edits the subscriber, rewrites
# "gpsi" with its own MSISDN field, and deletes the document with the
# subscriber.
# --remove removes gpsiList, afIdGpsis and allowedAfIds, and keeps the "ueId"
# and the "gpsi" of the web console. --delete deletes the whole document, for a
# test subscriber that is not in the web console.
set -euo pipefail

usage='usage: provision-gpsi.sh <supi> [--msisdn G] [--extid G]... [--af AF_ID=G]... [--allowed-af AF_ID]... | --remove | --delete'
supi="${1:?$usage}"
shift
db="${MONGO_URL:-mongodb://127.0.0.1:27017/free5gc}"
coll="subscriptionData.identityData"

# Each value is checked against a pattern without quotes, so that it can go
# into the script of mongosh as it is.
supi_re='^(imsi-[0-9]{5,15}|nai-[A-Za-z0-9._~+-]+@[A-Za-z0-9.-]+|gci-[A-Za-z0-9._~+@-]+|gli-[A-Za-z0-9._~+@-]+)$'
msisdn_re='^msisdn-[0-9]{5,15}$'
extid_re='^extid-[A-Za-z0-9._~+-]+@[A-Za-z0-9.-]+$'
afid_re='^[A-Za-z0-9.-]+\.[0-9A-Fa-f]{10}$'
[[ "$supi" =~ $supi_re ]] || { echo "SUPI must be imsi-, nai-, gci- or gli- (TS 23.003 cl. 2.2A)" >&2; exit 1; }

action=set
msisdn=""
extids=()
afs=()
allowed=()
while [ $# -gt 0 ]; do
    case "$1" in
    --msisdn)
        msisdn="${2:?$usage}"; shift 2
        [[ "$msisdn" =~ $msisdn_re ]] || { echo "MSISDN must be msisdn-<5 to 15 digits>" >&2; exit 1; } ;;
    --extid)
        [[ "${2:?$usage}" =~ $extid_re ]] || { echo "External Identifier must be extid-<local id>@<domain>" >&2; exit 1; }
        extids+=("$2"); shift 2 ;;
    --af)
        af="${2%%=*}"; gpsi="${2#*=}"
        [[ "$af" =~ $afid_re ]] || { echo "AF_ID must be <FQDN>.<10 hex digits>" >&2; exit 1; }
        [[ "$gpsi" =~ $msisdn_re || "$gpsi" =~ $extid_re ]] || { echo "the GPSI of $af must be an MSISDN or an External Identifier" >&2; exit 1; }
        afs+=("$af" "$gpsi"); shift 2 ;;
    --allowed-af)
        [[ "${2:?$usage}" =~ $afid_re ]] || { echo "AF_ID must be <FQDN>.<10 hex digits>" >&2; exit 1; }
        allowed+=("$2"); shift 2 ;;
    --remove) action=remove; shift ;;
    --delete) action=delete; shift ;;
    *) echo "$usage" >&2; exit 1 ;;
    esac
done

# JavaScript literals of the checked values.
js_list() { local v out=""; for v in "$@"; do out="${out:+$out, }'$v'"; done; echo "[$out]"; }
js_map() { local out=""; while [ $# -ge 2 ]; do out="${out:+$out, }'$1': '$2'"; shift 2; done; echo "{$out}"; }

case "$action" in
remove)
    update="{\$unset: {gpsiList: '', afIdGpsis: '', allowedAfIds: ''}}"
    script="const r = c.updateOne({ueId: '$supi'}, $update); if (r.matchedCount !== 1) { print('no identity data of $supi'); quit(1); }" ;;
delete)
    script="const r = c.deleteOne({ueId: '$supi'}); print('deleted: ' + r.deletedCount);" ;;
set)
    set="ueId: '$supi'"
    unset=""
    [ -n "$msisdn" ] && set="$set, gpsi: '$msisdn'"
    if [ "${#extids[@]}" -gt 0 ]; then set="$set, gpsiList: $(js_list "${extids[@]}")"; else unset="$unset gpsiList: '',"; fi
    if [ "${#afs[@]}" -gt 0 ]; then set="$set, afIdGpsis: $(js_map "${afs[@]}")"; else unset="$unset afIdGpsis: '',"; fi
    if [ "${#allowed[@]}" -gt 0 ]; then set="$set, allowedAfIds: $(js_list "${allowed[@]}")"; else unset="$unset allowedAfIds: '',"; fi
    update="{\$set: {$set}"
    if [ -n "$unset" ]; then update="$update, \$unset: {${unset%,}}"; fi
    update="$update}"
    script="c.updateOne({ueId: '$supi'}, $update, {upsert: true});" ;;
esac

mongosh --quiet "$db" --eval "
const c = db.getCollection('$coll');
$script
const d = c.findOne({ueId: '$supi'}, {_id: 0});
printjson(d === null ? {ueId: '$supi', identityData: 'none'} : d);
"
