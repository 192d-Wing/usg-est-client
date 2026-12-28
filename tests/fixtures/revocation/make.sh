#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 U.S. Federal Government (in countries where recognized)
#
# Makes the CRLs and certificates in rsa/ and p256/ for the tests of src/revocation.rs.
# Needs OpenSSL 3.4 or later. Run it here; the keys are deleted at the end.
#
# All CRLs are signed with the key of ca.pem and list leaf.pem or no certificate.
#
#   ca.pem                   CA, name in UTF8String
#   ca-printable.pem         same key, name in PrintableString, other case and spaces
#   ca-other-name.pem        same key, another name
#   ca-accent.pem            same key, name with an accent in UTF8String
#   ca-accent-bmp.pem        same key, the same name in BMPString
#   leaf.pem                 issued by ca.pem, distribution points http://127.0.0.1:99999/{1,2}.crl
#   leaf-accent.pem          the same, issued by ca-accent.pem
#   leaf-ten-urls.pem        ldap, /1.crl twice, /2.crl to /10.crl
#   leaf-local-urls.pem      a local server under six spellings
#   leaf-user-url.pem        URL with a user name and password
#   leaf-name-url.pem        http://crl.example.com:99999/1.crl
#   leaf-https-url.pem       https://127.0.0.1:99999/1.crl
#   leaf-bad-points.pem      distribution points that cannot be decoded
#   leaf-no-points.pem       no distribution points
#
#   listed.pem, unlisted.pem             CRL of ca.pem
#   printable-listed.pem, printable-unlisted.pem, other-name-listed.pem
#   accent-listed.pem, accent-bmp-listed.pem
#   user-only-listed.pem                 onlyContainsUserCerts
#   attribute-only-listed.pem            onlyContainsAttributeCerts
#   other-hash.pem                       SHA-384 inside, signed and labelled with SHA-256
#   no-null.pem                          rsa only: no NULL parameters outside
#
# Port 99999 is replaced by the tests; the signature of the leaf is not checked there.

set -euo pipefail
cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

sign_ca() { # name subject encoding
    printf '[req]\ndistinguished_name = dn\nstring_mask = %s\nutf8 = yes\n[dn]\n' "$3" > "$work/req.cnf"
    printf '[ca]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\n' >> "$work/req.cnf"
    openssl req -x509 -new -utf8 -config "$work/req.cnf" -extensions ca -key "$work/ca.key" -sha256 \
        -subj "$2" -not_before 20260101000000Z -not_after 21260101000000Z -out "$dir/$1.pem"
}

leaf() { # name issuer extension-lines
    printf '[leaf]\nbasicConstraints = CA:FALSE\nauthorityKeyIdentifier = keyid\n%b\n' "$3" > "$work/leaf.cnf"
    openssl x509 -new -force_pubkey "$work/leaf.pub" -subj /CN=leaf.example.com -set_serial 0x1000 -sha256 \
        -CA "$dir/$2.pem" -CAkey "$work/ca.key" -extfile "$work/leaf.cnf" -extensions leaf \
        -not_before 20260101000000Z -not_after 21260101000000Z -out "$dir/$1.pem" 2> "$work/log" ||
        { cat "$work/log" >&2; exit 1; }
}

crl() { # name issuer listed|unlisted [extension-lines] [digest]
    : > "$work/index.txt"
    echo 01 > "$work/crlnumber"
    [ "$3" = unlisted ] ||
        printf 'R\t21260101000000Z\t260101000000Z\t1000\tunknown\t/CN=leaf.example.com\n' > "$work/index.txt"
    printf '[ca]\ndefault_ca = d\n[d]\ndatabase = %s\ncrlnumber = %s\ndefault_md = %s\n[ext]\nauthorityKeyIdentifier = keyid\n%b\n' \
        "$work/index.txt" "$work/crlnumber" "${5:-sha256}" "${4:-}" > "$work/crl.cnf"
    openssl ca -gencrl -config "$work/crl.cnf" -cert "$dir/$2.pem" -keyfile "$work/ca.key" -crlexts ext \
        -crl_lastupdate 20260101000000Z -crl_nextupdate 21260101000000Z -out "$dir/$1.pem" 2> "$work/log" ||
        { cat "$work/log" >&2; exit 1; }
}

relabel() { # file algorithm: sign the inner part again with SHA-256 and this outer algorithm
    local header
    header="$(openssl asn1parse -in "$dir/$1.pem" | sed -nE '1s/.*hl=([0-9]+).*/\1/p')"
    openssl asn1parse -in "$dir/$1.pem" -strparse "$header" -noout -out "$work/tbs.der"
    openssl dgst -sha256 -sign "$work/ca.key" -out "$work/sig.bin" "$work/tbs.der"
    perl -e '
        sub tlv { my ($tag, $v) = @_; my $n = length $v;
            my $len = $n < 128 ? chr $n : $n < 256 ? "\x81" . chr $n : "\x82" . pack "n", $n;
            return chr($tag) . $len . $v; }
        sub slurp { local $/; open my $f, "<:raw", shift or die $!; return <$f>; }
        binmode STDOUT;
        print tlv(0x30, slurp($ARGV[0]) . tlv(0x30, pack "H*", $ARGV[2])
            . tlv(0x03, "\0" . slurp($ARGV[1])));
    ' "$work/tbs.der" "$work/sig.bin" "$2" > "$work/crl.der"
    {
        echo '-----BEGIN X509 CRL-----'
        openssl base64 -in "$work/crl.der"
        echo '-----END X509 CRL-----'
    } > "$dir/$1.pem"
}

# What OpenSSL says about the leaf with this CRL. A refusal needs a verification error.
verify() { # expected-error|OK ca leaf crl
    local verdict
    openssl verify -crl_check -CAfile "$dir/$2.pem" -CRLfile "$dir/$4.pem" "$dir/$3.pem" > "$work/log" 2>&1 || true
    verdict="$(sed -nE 's/^error ([0-9]+) at.*/\1/p; s/.*: OK$/OK/p' "$work/log" | head -1)"
    echo "$kind $2 $3 $4: $(grep -m 1 -E '^error|OK$' "$work/log" | sed 's/.*: //')"
    [ "$verdict" = "$1" ] || { echo "expected $1" >&2; cat "$work/log" >&2; exit 1; }
}

points() { # url...
    local url list=''
    for url in "$@"; do list="$list,URI:$url"; done
    printf 'crlDistributionPoints = %s' "${list#,}"
}

for kind in rsa p256; do
    dir="$kind"
    rm -rf "$dir"
    mkdir "$dir"
    if [ "$kind" = rsa ]; then
        key=(-algorithm RSA -pkeyopt rsa_keygen_bits:2048)
        sha256_alg=06092a864886f70d01010b0500
    else
        key=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256)
        sha256_alg=06082a8648ce3d040302
    fi
    openssl genpkey -quiet "${key[@]}" -out "$work/ca.key"
    openssl genpkey -quiet "${key[@]}" -out "$work/leaf.key"
    openssl pkey -in "$work/leaf.key" -pubout -out "$work/leaf.pub"

    sign_ca ca "/O=Revocation Tests/CN=Issuing CA $kind" utf8only
    sign_ca ca-printable "/O=REVOCATION  tests/CN=issuing ca $kind " default
    sign_ca ca-other-name "/O=Revocation Tests/CN=Other CA $kind" utf8only
    sign_ca ca-accent "/O=Revocation Tests/CN=Prüf CA" utf8only
    sign_ca ca-accent-bmp "/O=Revocation Tests/CN=Prüf CA" 'MASK:0x800'

    local_url=http://127.0.0.1:99999
    leaf leaf ca "$(points $local_url/1.crl $local_url/2.crl)"
    leaf leaf-accent ca-accent "$(points $local_url/1.crl)"
    leaf leaf-ten-urls ca "$(points ldap://127.0.0.1/cn=ca $local_url/1.crl $local_url/1.crl \
        $(seq -f "$local_url/%g.crl" 2 10))"
    # Six spellings of the loopback address, which the checker has to refuse. They are plain
    # http on purpose: CRLs are signed. Nothing is downloaded here, so S5332 does not apply.
    local_urls=(
        "$local_url/1.crl"
        http://0x7f.1:99999/2.crl                  # NOSONAR
        http://2130706433:99999/3.crl              # NOSONAR
        http://0177.0.0.1:99999/4.crl              # NOSONAR
        'http://[::ffff:127.0.0.1]:99999/5.crl'    # NOSONAR
        http://localhost:99999/6.crl
    )
    leaf leaf-local-urls ca "$(points "${local_urls[@]}")"
    leaf leaf-user-url ca "$(points http://someone:secret@127.0.0.1:99999/1.crl)"
    leaf leaf-name-url ca "$(points http://crl.example.com:99999/1.crl)"
    leaf leaf-https-url ca "$(points https://127.0.0.1:99999/1.crl)"
    leaf leaf-bad-points ca 'crlDistributionPoints = DER:30:03:02:01:01'
    leaf leaf-no-points ca ''

    crl listed ca listed
    crl unlisted ca unlisted
    crl printable-listed ca-printable listed
    crl printable-unlisted ca-printable unlisted
    crl other-name-listed ca-other-name listed
    crl accent-listed ca-accent listed
    crl accent-bmp-listed ca-accent-bmp listed
    crl user-only-listed ca listed 'issuingDistributionPoint = critical, @idp\n[idp]\nonlyuser = TRUE'
    crl attribute-only-listed ca listed 'issuingDistributionPoint = critical, @idp\n[idp]\nonlyAA = TRUE'
    crl other-hash ca unlisted '' sha384
    relabel other-hash "$sha256_alg"

    verify 23 ca leaf listed
    verify OK ca leaf unlisted
    verify 23 ca leaf printable-listed
    verify OK ca leaf printable-unlisted
    verify 3 ca leaf other-name-listed
    verify 23 ca-accent leaf-accent accent-listed
    verify 23 ca leaf user-only-listed
    verify 44 ca leaf attribute-only-listed
    verify 8 ca leaf other-hash
    if [ "$kind" = rsa ]; then
        crl no-null ca unlisted
        relabel no-null 06092a864886f70d01010b
        verify 8 ca leaf no-null
    fi
    # OpenSSL converts both names to UTF-8. The checker does not, and refuses the CRL.
    verify 23 ca-accent leaf-accent accent-bmp-listed
done
