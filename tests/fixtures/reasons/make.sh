#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 U.S. Federal Government (in countries where recognized)
#
# Makes certificates whose CRL distribution points have `reasons`, for the tests of
# src/revocation.rs. Needs OpenSSL 3.4 or later. Run it here; the keys are deleted at the end.
#
#   ca.pem                       P-256 CA
#   listed.pem, unlisted.pem     CRLs without an issuing distribution point
#
# Leaves with the distribution points http://127.0.0.1:99999/{1,2}.crl, "some" with the
# reasons keyCompromise and CACompromise, "all" without reasons:
#
#   some.pem                     1 some
#   some-some.pem                1 some, 2 some
#   some-all.pem                 1 some, 2 all
#   same-some-all.pem            1 some, 1 all
#   same-all-some.pem            1 all, 1 some
#
# Port 99999 is replaced by the tests; the signature of the leaf is not checked there.

set -euo pipefail
cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

dates=(-not_before 20260101000000Z -not_after 21260101000000Z)
for key in ca leaf; do
    openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/$key.key"
done
openssl pkey -in "$work/leaf.key" -pubout -out "$work/leaf.pub"
printf '[req]\ndistinguished_name = dn\n[dn]\n[ca]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\n' > "$work/ca.cnf"
openssl req -x509 -new -config "$work/ca.cnf" -extensions ca -key "$work/ca.key" -sha256 \
    -subj "/CN=Reasons Test CA" "${dates[@]}" -out ca.pem

leaf() { # name point...
    local name="$1"
    shift
    {
        printf '[leaf]\nbasicConstraints = CA:FALSE\ncrlDistributionPoints = %s\n' "$(IFS=,; echo "$*")"
        for number in 1 2; do
            printf '[all%s]\nfullname = URI:http://127.0.0.1:99999/%s.crl\n' "$number" "$number"
            printf '[some%s]\nfullname = URI:http://127.0.0.1:99999/%s.crl\n' "$number" "$number"
            printf 'reasons = keyCompromise, CACompromise\n'
        done
    } > "$work/leaf.cnf"
    openssl x509 -new -force_pubkey "$work/leaf.pub" -subj /CN=leaf.example.com -set_serial 0x1000 \
        -sha256 -CA ca.pem -CAkey "$work/ca.key" -extfile "$work/leaf.cnf" -extensions leaf \
        "${dates[@]}" -out "$name.pem" 2> "$work/log" || { cat "$work/log" >&2; exit 1; }
    echo "$name"
    openssl x509 -in "$name.pem" -noout -ext crlDistributionPoints
}

leaf some some1
leaf some-some some1 some2
leaf some-all some1 all2
leaf same-some-all some1 all1
leaf same-all-some all1 some1

for crl in listed unlisted; do
    : > "$work/index.txt"
    [ "$crl" = unlisted ] ||
        printf 'R\t21260101000000Z\t260101000000Z\t1000\tunknown\t/CN=leaf.example.com\n' > "$work/index.txt"
    echo 01 > "$work/crlnumber"
    printf '[ca]\ndefault_ca = d\n[d]\ndatabase = %s\ncrlnumber = %s\ndefault_md = sha256\n' \
        "$work/index.txt" "$work/crlnumber" > "$work/crl.cnf"
    openssl ca -gencrl -config "$work/crl.cnf" -cert ca.pem -keyfile "$work/ca.key" \
        -crl_lastupdate 20260101000000Z -crl_nextupdate 21260101000000Z -out "$crl.pem" \
        2> "$work/log" || { cat "$work/log" >&2; exit 1; }
    echo "$crl: $(openssl verify -crl_check -CAfile ca.pem -CRLfile "$crl.pem" some.pem 2>&1 | grep -E '^error|OK$')"
done
