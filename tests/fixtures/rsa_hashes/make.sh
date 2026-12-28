#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 U.S. Federal Government (in countries where recognized)
#
# Makes the certificates and CRLs of an RSA-3072 CA that signs with each hash, for the tests
# of src/validation.rs and src/revocation.rs. Needs OpenSSL 3.4 or later. Run it here; the
# keys are deleted at the end.
#
#   ca.pem                       CA, self-signed with SHA-256
#   leaf-sha{256,384,512}.pem    serial number 0x1000
#   crl-sha{256,384,512}.pem     list the serial number 0x1000

set -euo pipefail
cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

dates=(-not_before 20260101000000Z -not_after 21260101000000Z)
openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$work/ca.key"
openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$work/leaf.key"
openssl pkey -in "$work/leaf.key" -pubout -out "$work/leaf.pub"

printf '[req]\ndistinguished_name = dn\n[dn]\n[ca]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\n' > "$work/ca.cnf"
printf '[leaf]\nbasicConstraints = CA:FALSE\n' > "$work/leaf.cnf"
openssl req -x509 -new -config "$work/ca.cnf" -extensions ca -key "$work/ca.key" -sha256 \
    -subj "/CN=RSA Hash Test CA" "${dates[@]}" -out ca.pem

for hash in sha256 sha384 sha512; do
    openssl x509 -new -force_pubkey "$work/leaf.pub" -subj /CN=leaf.example.com -set_serial 0x1000 \
        -"$hash" -CA ca.pem -CAkey "$work/ca.key" -extfile "$work/leaf.cnf" -extensions leaf \
        "${dates[@]}" -out "leaf-$hash.pem" 2> "$work/log" || { cat "$work/log" >&2; exit 1; }

    printf 'R\t21260101000000Z\t260101000000Z\t1000\tunknown\t/CN=leaf.example.com\n' > "$work/index.txt"
    echo 01 > "$work/crlnumber"
    printf '[ca]\ndefault_ca = d\n[d]\ndatabase = %s\ncrlnumber = %s\ndefault_md = %s\n' \
        "$work/index.txt" "$work/crlnumber" "$hash" > "$work/crl.cnf"
    openssl ca -gencrl -config "$work/crl.cnf" -cert ca.pem -keyfile "$work/ca.key" \
        -crl_lastupdate 20260101000000Z -crl_nextupdate 21260101000000Z \
        -out "crl-$hash.pem" 2> "$work/log" || { cat "$work/log" >&2; exit 1; }

    # What OpenSSL says
    openssl verify -CAfile ca.pem "leaf-$hash.pem"
    openssl crl -in "crl-$hash.pem" -CAfile ca.pem -noout -verify
    openssl x509 -in "leaf-$hash.pem" -noout -text | grep -m 1 'Signature Algorithm'
    openssl crl -in "crl-$hash.pem" -noout -text | grep -m 1 'Signature Algorithm'
done
