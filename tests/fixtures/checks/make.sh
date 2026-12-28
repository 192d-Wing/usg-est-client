#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 U.S. Federal Government (in countries where recognized)
#
# Makes the test certificates for the path checks of src/validation.rs, in rsa/ (RSA 2048
# with SHA-256) and p256/ (P-256 with SHA-256), and compares each verdict with
# `openssl verify`. Used by tests/validation_checks_test.rs, src/validation/policy.rs and
# src/name_match.rs.
# Needs perl and OpenSSL 3.4 or newer. The private keys stay in a temporary directory that is
# deleted at the end, so a new run replaces every file.
#
# A leaf is called <CA>-leaf-policy (has certificatePolicies), <CA>-leaf-none (has other
# extensions only) or <CA>-leaf-bare (has no extensions). Policy A is the usual policy,
# B another one: <CA>-leaf-policy has A, <CA>-leaf-other has B, <CA>-leaf-any anyPolicy.
#
#   root.pem                 self-signed root without certificatePolicies
#   root-policies.pem        same name and key, with certificatePolicies
#
# CAs below the root. All have certificatePolicies, except plain:
#
#   require0.pem             requireExplicitPolicy:0
#   skip1.pem, skip2.pem     requireExplicitPolicy:1 and :2
#   skip256.pem              requireExplicitPolicy:256, two content bytes in DER
#   skip1-sub.pem            issued by skip1, no policyConstraints
#   skip1-larger.pem         issued by skip1, requireExplicitPolicy:5
#   plain.pem                no certificatePolicies
#   plain-require0.pem       issued by plain, requireExplicitPolicy:0
#   plain-leaf-own.pem       leaf of plain with its own requireExplicitPolicy:0, no policies
#
#   bad-constraints.pem      policyConstraints is not a SEQUENCE
#   bad-policies.pem         certificatePolicies is not a SEQUENCE
#   empty-policies.pem       certificatePolicies is an empty SEQUENCE, against its
#                            SIZE (1..MAX). OpenSSL accepts it, the crate does not
#   names.pem                nameConstraints, permitted: DNS names below example.com and
#                            directory names below O=EST Test Organization
#   bad-names.pem            nameConstraints is not a SEQUENCE
#
# Which policies are valid. All have policy A and requireExplicitPolicy:0 unless noted:
#
#   listed.pem               no policyConstraints
#   any.pem                  anyPolicy
#   both.pem                 policies A and B
#   both-sub.pem             issued by both, policy B
#   map.pem                  policyMappings A to B
#   any-map.pem              anyPolicy, policyMappings A to B
#   map-chain.pem            issued by map, policy B, policyMappings B to A
#   inhibit-map0.pem         inhibitPolicyMapping:0
#   inhibit-map1.pem         inhibitPolicyMapping:1
#   inhibit-map0-map.pem, inhibit-map1-map.pem
#                            issued by these two, policyMappings A to B
#   inhibit-any0.pem         inhibitAnyPolicy:0
#   inhibit-any0-self.pem    CA issued by inhibit-any0 with the same name and another key,
#                            anyPolicy, no policyConstraints
#   inhibit-any1.pem         inhibitAnyPolicy:1
#   inhibit-any1-sub.pem     issued by inhibit-any1, anyPolicy
#   map-to-any.pem           no policyConstraints, policyMappings A to anyPolicy
#   map-from-any.pem         no policyConstraints, policyMappings anyPolicy to B
#   bad-mappings.pem         no policyConstraints, policyMappings is not a SEQUENCE
#   bad-inhibit-any.pem      no policyConstraints, inhibitAnyPolicy is not an INTEGER
#
# Name constraints. nc-<x>.pem has the constraints that are listed at its make call, and
# nc-<x>-<y>.pem below it is a leaf with the names listed there. nc-dns-sub.pem is a CA
# below nc-dns with other constraints. nc-dn-far.pem is a CA below nc-dn with a name outside
# the permitted ones, nc-self-new.pem one below nc-self with the same name.
#
# Critical extensions, in leaves below plain.pem unless noted:
#
#   plain-critical.pem       every extension that the crate processes in a leaf, critical
#   plain-unknown.pem        extension 1.2.3.4.5, not critical
#   plain-unknown-critical.pem  the same, critical
#   critical-ca.pem          CA with 1.2.3.4.5 critical, and a leaf below it
#   plain-crl-critical.pem   cRLDistributionPoints, critical. OpenSSL accepts it
#   plain-duplicate.pem      extension 1.2.3.4.5 twice, not critical
#   plain-qualifier.pem      critical certificatePolicies with an unknown qualifier.
#                            OpenSSL accepts it
#   plain-bad-usage.pem      critical keyUsage that is not a BIT STRING
#
# Several paths. Certificates of one name:
#
#   roll-old.pem, roll-new.pem         a root before and after a change of its key
#   roll-new-with-old.pem, roll-old-with-new.pem
#                                      the new key signed with the old one, and the reverse
#   roll-forged.pem                    like roll-old-with-new.pem, signed with a foreign key
#   roll-old-leaf-none.pem, roll-new-leaf-none.pem
#   rekey-old.pem, rekey-new.pem       CA below the root before and after a change of its key
#   rekey-new-leaf-none.pem
#   cross.pem                          CA below the root
#   cross-stranger.pem                 the same key, issued by a CA that is not passed on
#   cross-expired.pem                  the same key, valid in 2020 only
#   cross-names.pem                    the same key, nameConstraints that exclude the leaf
#   cross-policy.pem                   the same key, requireExplicitPolicy:0
#   cross-other-key.pem                another key
#   cross-leaf-none.pem
#   loop-a.pem, loop-b.pem             two CAs that issued each other
#   loop-a-leaf-none.pem
#
# Path length and key usage, without policies:
#
#   path0.pem                pathlen:0
#   path0-sub.pem            CA issued by path0, against its pathlen
#   path0-self.pem           CA issued by path0 with the same name and another key
#   path1.pem                pathlen:1
#   path1-sub.pem            issued by path1, pathlen:5
#   path1-sub-sub.pem        CA issued by path1-sub, against the pathlen of path1
#   no-certsign.pem          keyUsage has cRLSign only
#   no-keyusage.pem          no keyUsage
#   bad-keyusage.pem         keyUsage is not a BIT STRING
#
# Leaves of plain, signed again with SHA-256 over the finished TBSCertificate:
#
#   plain-leaf-resigned.pem    the same algorithm inside and outside
#   plain-leaf-other-hash.pem  SHA-384 inside, SHA-256 outside
#   plain-leaf-other-null.pem  parameters differ: NULL inside only (RSA), outside only (P-256)
#
# Names, in p256/ only. All are self-signed CAs with one key, so that a leaf which names one
# of them as its issuer is valid below another only if OpenSSL takes the names as equal.
# UTF8String unless noted:
#
#   dn-base.pem              O=Example Org, CN=Name Test
#   dn-printable.pem         the same as PrintableString
#   dn-spacing.pem           the same with other case and spaces
#   dn-other.pem             another CN
#   dn-short.pem             O=Example Org only
#   dn-order.pem             the two RDNs in the other order
#   dn-accent.pem            a CN outside ASCII
#   dn-accent-bmp.pem        the same as BMPString
#   dn-set.pem               one RDN with CN=Name and OU=Unit
#   dn-set-spacing.pem       the same with spaces after the CN, which changes the DER order
#   dn-set-other.pem         one RDN with CN=Name and OU=Other
#   dn-*-leaf.pem            issued by the CA of that name

set -euo pipefail

out="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# OpenSSL needs the key identifiers to tell two CAs with one name apart.
# 1.3.6.1.4.1.32473 is the enterprise number for documentation (RFC 5612).
cat > "$work/ext.cnf" <<'CNF'
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[ca_policies]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
certificatePolicies = 1.3.6.1.4.1.32473.1

[ca_constraints]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
certificatePolicies = 1.3.6.1.4.1.32473.1
policyConstraints = critical, ${ENV::POLICY_CONSTRAINTS}

[ca_raw_policies]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
certificatePolicies = ${ENV::RAW_POLICIES}

[ca_names]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical, ${ENV::NAME_CONSTRAINTS}

[ca_path]
basicConstraints = critical, CA:TRUE, pathlen:${ENV::PATH_LENGTH}
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[ca_usage]
basicConstraints = critical, CA:TRUE
keyUsage = critical, ${ENV::KEY_USAGE}
subjectKeyIdentifier = hash

[ca_no_usage]
basicConstraints = critical, CA:TRUE
subjectKeyIdentifier = hash

[permitted_dn]
O = EST Test Organization

[policy]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectAltName = DNS:leaf.example.com
authorityKeyIdentifier = keyid
certificatePolicies = 1.3.6.1.4.1.32473.1

[other]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectAltName = DNS:leaf.example.com
authorityKeyIdentifier = keyid
certificatePolicies = 1.3.6.1.4.1.32473.2

[any]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectAltName = DNS:leaf.example.com
authorityKeyIdentifier = keyid
certificatePolicies = 2.5.29.32.0

[none]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectAltName = DNS:leaf.example.com
authorityKeyIdentifier = keyid

[own]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
policyConstraints = critical, requireExplicitPolicy:0

[bare]
subjectKeyIdentifier = none
authorityKeyIdentifier = none
CNF
export POLICY_CONSTRAINTS=requireExplicitPolicy:0
export RAW_POLICIES=DER:05:00
export PATH_LENGTH=0
export KEY_USAGE=cRLSign
export NAME_CONSTRAINTS=permitted\;DNS:example.com

serial=4096
new_key() { # name
    if [ "$tree" = rsa ]; then
        openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/$1.key"
    else
        openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/$1.key"
    fi
}

issue() { # file cn key issuer section; the issuer "self" makes a root, $subject replaces cn
    serial=$((serial + 1))
    openssl req -new -key "$work/$3.key" -out "$work/req.pem" \
        -subj "${subject:-/O=EST Test Organization/CN=$2}"
    if [ "$4" = self ]; then
        signer=(-signkey "$work/$3.key")
    else
        signer=(-CA "$dir/$4.pem" -CAkey "$work/$4.key")
    fi
    openssl x509 -req -in "$work/req.pem" -out "$dir/$1.pem" "${signer[@]}" "-${digest:-sha256}" \
        -set_serial "$serial" -extfile "$work/ext.cnf" -extensions "$5" \
        -not_before "${from:-20260101}000000Z" -not_after "${to:-21260101}000000Z" 2> "$work/log" ||
        { cat "$work/log" >&2; exit 1; }
}

ca() { # name issuer section
    new_key "$1"
    issue "$1" "Checks $1 $tree" "$1" "$2" "$3"
}

policy_ca() { # name issuer policies extension-lines...
    {
        printf '\n[x_%s_%s]\n' "$tree" "$1"
        echo 'basicConstraints = critical, CA:TRUE'
        echo 'keyUsage = critical, keyCertSign, cRLSign'
        echo 'subjectKeyIdentifier = hash'
        echo 'authorityKeyIdentifier = keyid'
        echo "certificatePolicies = $3"
        printf '%s\n' "${@:4}"
    } >> "$work/ext.cnf"
    ca "$1" "$2" "x_${tree}_$1"
}

leaves() { # CA kinds...
    local parent="$1" kind
    shift
    for kind in "$@"; do
        issue "$parent-leaf-$kind" leaf.example.com leaf "$parent" "$kind"
    done
}

name() { # file string-mask subject
    printf '[req]\ndistinguished_name = dn\nstring_mask = MASK:%s\n[dn]\n' "$2" > "$work/req.cnf"
    openssl req -new -config "$work/req.cnf" -utf8 -key "$work/dn.key" \
        -out "$work/req.pem" -subj "$3"
    openssl x509 -req -in "$work/req.pem" -out "$dir/$1.pem" -signkey "$work/dn.key" \
        -sha256 -set_serial 1 -extfile "$work/ext.cnf" -extensions ca \
        -not_before 20260101000000Z -not_after 21260101000000Z 2> "$work/log" ||
        { cat "$work/log" >&2; exit 1; }
    cp "$work/dn.key" "$work/$1.key"
}

same_name() { # accept|refuse dn dn
    issue "$3-leaf" leaf.example.com leaf "$3" none
    verify_below "$1" "$2" "$3-leaf"
}

names_ca() { # name issuer constraints-value extra-lines...
    {
        printf '\n[n_%s_%s]\n' "$tree" "$1"
        echo 'basicConstraints = critical, CA:TRUE'
        echo 'keyUsage = critical, keyCertSign, cRLSign'
        echo 'subjectKeyIdentifier = hash'
        echo 'authorityKeyIdentifier = keyid'
        [ -z "$3" ] || echo "nameConstraints = critical, $3"
        printf '%s\n' "${@:4}"
    } >> "$work/ext.cnf"
    new_key "$1"
    subject="${subject:-/O=EST Test Organization/CN=Checks $1 $tree}" \
        issue "$1" '' "$1" "$2" "n_${tree}_$1"
}

names_leaf() { # accept|refuse CAs suffix subjectAltName subject [extra-lines...]
    local expected="$1" cas="$2" parent file
    parent="${cas##* }"
    file="$parent-$3"
    {
        printf '\n[n_%s_%s]\n' "$tree" "$file"
        echo 'basicConstraints = critical, CA:FALSE'
        echo 'authorityKeyIdentifier = keyid'
        [ -z "$4" ] || echo "subjectAltName = $4"
        printf '%s\n' "${@:6}"
    } >> "$work/ext.cnf"
    subject="${5:-/O=EST Test Organization/CN=Leaf}" \
        issue "$file" '' leaf "$parent" "n_${tree}_$file"
    # shellcheck disable=SC2086
    verify "${expected/differs/accept}" "$file" $cas
}

# Signs the TBSCertificate of a file again with SHA-256 and writes it with another outer
# AlgorithmIdentifier, given as the hexadecimal content of the SEQUENCE. A substitution
# changes the TBSCertificate first and must keep its length.
resign() { # file key algorithm [perl-substitution]
    openssl asn1parse -in "$dir/$1.pem" -strparse 4 -noout -out "$work/tbs.der"
    [ -z "${4:-}" ] || perl -0777 -pi -e "BEGIN { binmode STDIN; binmode STDOUT } $4" "$work/tbs.der"
    openssl dgst -sha256 -sign "$work/$2.key" -out "$work/sig.bin" "$work/tbs.der"
    perl -e '
        sub tlv { my ($tag, $v) = @_; my $n = length $v;
            my $len = $n < 128 ? chr $n : $n < 256 ? "\x81" . chr $n : "\x82" . pack "n", $n;
            return chr($tag) . $len . $v; }
        sub slurp { local $/; open my $f, "<:raw", shift or die $!; return <$f>; }
        binmode STDOUT;
        print tlv(0x30, slurp($ARGV[0]) . tlv(0x30, pack "H*", $ARGV[2])
            . tlv(0x03, "\0" . slurp($ARGV[1])));
    ' "$work/tbs.der" "$work/sig.bin" "$3" > "$work/resigned.der"
    # Not with "openssl x509", which refuses a certificate with an extension twice.
    {
        echo '-----BEGIN CERTIFICATE-----'
        openssl base64 -in "$work/resigned.der"
        echo '-----END CERTIFICATE-----'
    } > "$dir/$1.pem"
}

# OpenSSL evaluates policies only with both policy options.
verify_below() { # accept|refuse anchors end-entity intermediates...
    local expected="$1" anchor="$2" leaf="$3" verdict reason='' name untrusted=()
    shift 3
    for name in "$@"; do untrusted+=(-untrusted "$dir/$name.pem"); done
    # $anchor can be a list.
    for name in $anchor; do cat "$dir/$name.pem"; done > "$work/anchors.pem"
    if openssl verify -policy_check -policy anyPolicy -partial_chain \
        -CAfile "$work/anchors.pem" ${untrusted[@]+"${untrusted[@]}"} \
        "$dir/$leaf.pem" > "$work/log" 2>&1; then
        verdict=accept
    elif reason="$(grep -m 1 -E '^error [0-9]+ at' "$work/log")"; then
        verdict=refuse
    else
        verdict="no verdict" # The command itself failed
    fi
    echo "$tree $anchor > $* > $leaf: $verdict $reason"
    if [ "$verdict" != "$expected" ]; then
        echo "expected $expected" >&2
        cat "$work/log" >&2
        exit 1
    fi
}

verify() { # accept|refuse end-entity intermediates...
    local expected="$1" root
    shift
    for root in root root-policies; do
        verify_below "$expected" "$root" "$@"
    done
}

# "differs" marks the leaves that the crate refuses and OpenSSL accepts.
cat >> "$work/ext.cnf" <<'CNF'

[dn_org]
O = EST Test Organization

[dn_org_case]
O = est  test ORGANIZATION

[dn_unit]
O = EST Test Organization
OU = Unit

[dn_unit_leaf]
O = EST Test Organization
OU = Unit
CN = Leaf

[dn_elsewhere]
O = Elsewhere
CNF
upn=1.3.6.1.4.1.311.20.2.3
name_constraints() { # for the root of $tree
    local subject=''

    names_ca nc-dns root 'permitted;DNS:example.com, permitted;DNS:example.net, excluded;DNS:bad.example.com'
    names_leaf accept nc-dns in 'DNS:example.com, DNS:A.Example.COM, DNS:*.example.net' ''
    names_leaf refuse nc-dns out 'DNS:example.org' ''
    names_leaf refuse nc-dns second 'DNS:example.com, DNS:example.org' ''
    names_leaf refuse nc-dns label 'DNS:badexample.com' ''
    names_leaf refuse nc-dns excluded 'DNS:a.BAD.example.com' ''
    names_leaf differs nc-dns wildcard 'DNS:*.example.com' ''
    names_leaf refuse nc-dns dot 'DNS:example.com.' ''
    names_leaf accept nc-dns other-forms 'IP:192.0.2.1, email:a@example.org, URI:https://example.org/' ''

    # Two CAs with overlapping lists: a name has to satisfy both.
    names_ca nc-dns-sub nc-dns 'permitted;DNS:www.example.com, permitted;DNS:example.org'
    names_leaf accept 'nc-dns nc-dns-sub' both 'DNS:a.www.example.com' ''
    names_leaf refuse 'nc-dns nc-dns-sub' upper 'DNS:example.com' ''
    names_leaf refuse 'nc-dns nc-dns-sub' lower 'DNS:example.org' ''

    names_ca nc-dot root 'permitted;DNS:.example.com'
    names_leaf accept nc-dot below 'DNS:www.example.com' ''
    names_leaf refuse nc-dot domain 'DNS:example.com' ''
    names_ca nc-no-dot root 'excluded;DNS:.example.com'
    names_leaf refuse nc-no-dot below 'DNS:www.example.com' ''
    names_leaf differs nc-no-dot domain 'DNS:example.com' ''
    names_leaf accept nc-no-dot other 'DNS:example.org' ''
    # SEQUENCE { [1] { SEQUENCE { [2] "" } } }: excluded, an empty DNS name
    names_ca nc-no-dns root DER:30:06:A1:04:30:02:82:00
    names_leaf refuse nc-no-dns dns 'DNS:example.com' ''
    names_leaf accept nc-no-dns none 'email:a@example.com' ''

    names_ca nc-email root 'permitted;email:example.com, permitted;email:.example.net, permitted;email:Ann@example.org, excluded;email:bob@example.com'
    names_leaf accept nc-email in 'email:ann@EXAMPLE.com, email:x@a.example.net, email:Ann@example.org' ''
    names_leaf refuse nc-email sub 'email:ann@a.example.com' ''
    names_leaf refuse nc-email domain 'email:x@example.net' ''
    names_leaf refuse nc-email mailbox 'email:eve@example.org' ''
    names_leaf refuse nc-email excluded 'email:bob@example.com' ''
    names_leaf differs nc-email excluded-case 'email:Bob@example.com' ''
    names_leaf accept nc-email subject '' '/O=EST Test Organization/CN=Leaf/emailAddress=ann@example.com'
    names_leaf refuse nc-email subject-out '' '/O=EST Test Organization/CN=Leaf/emailAddress=ann@elsewhere.com'
    names_leaf differs nc-email smtputf8 'otherName:1.3.6.1.5.5.7.8.9;UTF8:ann@example.com' ''

    names_ca nc-uri root 'permitted;URI:example.com, permitted;URI:.example.net, excluded;URI:bad.example.net'
    names_leaf accept nc-uri in 'URI:https://EXAMPLE.com/path, URI:https://user@a.example.net:8443/, URI:ldap://example.com/cn=x' ''
    names_leaf refuse nc-uri sub 'URI:https://www.example.com/' ''
    names_leaf refuse nc-uri domain 'URI:https://example.net/' ''
    names_leaf refuse nc-uri excluded 'URI:https://bad.example.net/' ''
    names_leaf refuse nc-uri user 'URI:https://example.com@elsewhere.com/' ''
    names_leaf refuse nc-uri no-host 'URI:urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6' ''
    names_leaf refuse nc-uri address 'URI:https://192.0.2.1/' ''

    names_ca nc-dn root 'permitted;dirName:dn_org_case, excluded;dirName:dn_unit'
    names_leaf accept nc-dn in 'dirName:dn_org' ''
    names_leaf refuse nc-dn out '' '/O=Elsewhere/CN=Leaf'
    names_leaf refuse nc-dn order '' '/CN=Leaf/O=EST Test Organization'
    names_leaf refuse nc-dn excluded '' '/O=EST Test Organization/OU=Unit/CN=Leaf'
    names_leaf refuse nc-dn san 'dirName:dn_elsewhere' ''
    names_leaf refuse nc-dn san-excluded 'dirName:dn_unit_leaf' ''
    subject='/O=Elsewhere/CN=Far CA' names_ca nc-dn-far nc-dn ''
    names_leaf refuse 'nc-dn nc-dn-far' in '' ''

    names_ca nc-ip root 'permitted;IP:192.0.2.0/255.255.255.0, permitted;IP:2001:db8::/ffff:ffff::, excluded;IP:192.0.2.128/255.255.255.128'
    names_leaf accept nc-ip in 'IP:192.0.2.1, IP:2001:db8::1' ''
    names_leaf refuse nc-ip out 'IP:198.51.100.1' ''
    names_leaf refuse nc-ip out6 'IP:2001:db9::1' ''
    names_leaf refuse nc-ip excluded 'IP:192.0.2.200' ''
    names_ca nc-ip-mask root 'permitted;IP:192.0.2.0/255.0.255.0'
    names_leaf differs nc-ip-mask in 'IP:192.0.2.1' ''

    # Forms that are not compared: refused only if the certificate has such a name.
    names_ca nc-upn root "permitted;otherName:$upn;UTF8:example.com"
    names_leaf accept nc-upn without 'DNS:example.com, otherName:1.3.6.1.4.1.32473.5;UTF8:x' ''
    names_leaf refuse nc-upn with "otherName:$upn;UTF8:ann@example.com" ''
    names_ca nc-rid root 'excluded;RID:1.3.6.1.4.1.32473.6'
    names_leaf accept nc-rid without 'DNS:example.com' ''
    names_leaf refuse nc-rid with 'RID:1.3.6.1.4.1.32473.7' ''

    # SEQUENCE { [0] { SEQUENCE { [2] "example.com", [1] 5 } } }: maximum 5
    names_ca nc-maximum root 'DER:30:14:A0:12:30:10:82:0B:65:78:61:6D:70:6C:65:2E:63:6F:6D:81:01:05'
    names_leaf refuse nc-maximum in 'DNS:example.com' ''
    # The same with [0] 1: minimum 1
    names_ca nc-minimum root 'DER:30:14:A0:12:30:10:82:0B:65:78:61:6D:70:6C:65:2E:63:6F:6D:80:01:01'
    names_leaf refuse nc-minimum in 'DNS:example.com' ''

    # RFC 5280 6.1.3 (b): the name of a self-issued CA is not checked, but its leaf is.
    subject="/O=Elsewhere/CN=Checks nc-self $tree" \
        names_ca nc-self root 'permitted;dirName:dn_org'
    subject="/O=Elsewhere/CN=Checks nc-self $tree" names_ca nc-self-new nc-self ''
    names_leaf accept 'nc-self nc-self-new' in '' ''
    names_leaf refuse 'nc-self nc-self-new' out '' '/O=Elsewhere/CN=Leaf'
}

custom_leaf() { # accept|refuse|differs CA suffix extension-lines...
    {
        printf '\n[c_%s_%s]\n' "$tree" "$2-$3"
        echo 'authorityKeyIdentifier = keyid'
        printf '%s\n' "${@:4}"
    } >> "$work/ext.cnf"
    issue "$2-$3" leaf.example.com leaf "$2" "c_${tree}_$2-$3"
    case "$1" in
        differs) verify accept "$2-$3" "$2" ;;
        later) ;;
        *) verify "$1" "$2-$3" "$2" ;;
    esac
}

critical_extensions() {
    # SEQUENCE { SEQUENCE { policy A, SEQUENCE { SEQUENCE { qualifier 1.2.3.4.5, NULL } } } }
    local qualifier=30:19:30:17:06:09:2B:06:01:04:01:81:FD:59:01:30:0A:30:08:06:04:2A:03:04:05:05:00
    custom_leaf accept plain critical 'basicConstraints = critical, CA:FALSE' \
        'keyUsage = critical, digitalSignature' 'extendedKeyUsage = critical, clientAuth' \
        'subjectAltName = critical, DNS:leaf.example.com' \
        "certificatePolicies = critical, $A" \
        'policyConstraints = critical, requireExplicitPolicy:3'
    custom_leaf accept plain unknown '1.2.3.4.5 = DER:05:00'
    custom_leaf refuse plain unknown-critical '1.2.3.4.5 = critical, DER:05:00'
    printf '\n[critical_ca_%s]\nbasicConstraints = critical, CA:TRUE\n%s\n' "$tree" \
        '1.2.3.4.5 = critical, DER:05:00' >> "$work/ext.cnf"
    ca critical-ca root "critical_ca_$tree"
    leaves critical-ca none
    verify refuse critical-ca-leaf-none critical-ca
    custom_leaf differs plain crl-critical \
        'crlDistributionPoints = critical, URI:http://crl.example.com/ca.crl'
    custom_leaf later plain duplicate '1.2.3.4.5 = DER:05:00' '1.2.3.4.6 = DER:05:00'
    resign plain-duplicate plain "$same" 's/\x2a\x03\x04\x06/\x2a\x03\x04\x05/'
    verify refuse plain-duplicate plain
    custom_leaf differs plain qualifier "certificatePolicies = critical, DER:$qualifier"
    custom_leaf refuse plain bad-usage 'keyUsage = critical, DER:05:00'
}

several_paths() {
    local roll="Checks roll $tree" rekey="Checks rekey $tree" cross="Checks cross $tree"
    printf '\n[%s]\nbasicConstraints = critical, CA:TRUE\nsubjectKeyIdentifier = hash\n%s\n%s\n' \
        "cross_names_$tree" 'authorityKeyIdentifier = keyid' \
        'nameConstraints = critical, permitted;DNS:example.org' >> "$work/ext.cnf"

    new_key roll-old
    new_key roll-new
    issue roll-old "$roll" roll-old self ca
    issue roll-new "$roll" roll-new self ca
    issue roll-new-with-old "$roll" roll-new roll-old ca
    issue roll-old-with-new "$roll" roll-old roll-new ca
    leaves roll-old none
    leaves roll-new none
    verify_below accept roll-old roll-new-leaf-none roll-new-with-old
    verify_below accept roll-new roll-old-leaf-none roll-old-with-new
    verify_below refuse roll-old roll-new-leaf-none
    verify_below refuse roll-old roll-new-leaf-none roll-new
    verify_below accept 'roll-old roll-new' roll-old-leaf-none
    verify_below accept 'roll-old roll-new' roll-new-leaf-none

    ca rekey-old root ca
    new_key rekey-new
    issue rekey-new "$rekey" rekey-new root ca
    issue rekey-old "$rekey" rekey-old root ca
    leaves rekey-new none
    verify_below accept 'root rekey-old' rekey-new-leaf-none rekey-new
    verify_below refuse rekey-old rekey-new-leaf-none

    ca cross root ca
    new_key stranger
    issue stranger "Checks stranger $tree" stranger self ca
    issue cross-stranger "$cross" cross stranger ca
    issue roll-forged-key "$roll" stranger self ca
    cp "$work/stranger.key" "$work/roll-forged-key.key"
    issue roll-forged "$roll" roll-old roll-forged-key ca
    rm "$dir/stranger.pem" "$dir/roll-forged-key.pem"
    from=20200101 to=20210101 issue cross-expired "$cross" cross root ca
    issue cross-names "$cross" cross root "cross_names_$tree"
    issue cross-policy "$cross" cross root ca_constraints
    issue cross-other-key "$cross" stranger root ca
    leaves cross none
    verify accept cross-leaf-none cross
    verify refuse cross-leaf-none cross-stranger
    verify refuse cross-leaf-none cross-expired
    verify refuse cross-leaf-none cross-names
    verify refuse cross-leaf-none cross-policy
    verify refuse cross-leaf-none cross-other-key
    verify_below refuse roll-new roll-old-leaf-none roll-forged

    new_key loop-a
    new_key loop-b
    issue loop-a "Checks loop-a $tree" loop-a self ca
    issue loop-b "Checks loop-b $tree" loop-b loop-a ca
    issue loop-a "Checks loop-a $tree" loop-a loop-b ca
    leaves loop-a none
    verify refuse loop-a-leaf-none loop-a loop-b
}

A=1.3.6.1.4.1.32473.1
B=1.3.6.1.4.1.32473.2
any=2.5.29.32.0
for tree in rsa p256; do
    dir="$out/$tree"
    mkdir -p "$dir"
    new_key leaf

    new_key root
    issue root "Checks root $tree" root self ca
    issue root-policies "Checks root $tree" root self ca_policies

    ca require0 root ca_constraints
    leaves require0 policy none bare
    for skip in 1 2 256; do
        POLICY_CONSTRAINTS="requireExplicitPolicy:$skip" ca "skip$skip" root ca_constraints
        leaves "skip$skip" policy none
    done
    ca skip1-sub skip1 ca_policies
    leaves skip1-sub policy none
    POLICY_CONSTRAINTS=requireExplicitPolicy:5 ca skip1-larger skip1 ca_constraints
    leaves skip1-larger policy none

    ca plain root ca
    leaves plain none own
    ca plain-require0 plain ca_constraints
    leaves plain-require0 policy

    POLICY_CONSTRAINTS=DER:05:00 ca bad-constraints root ca_constraints
    ca bad-policies root ca_raw_policies
    RAW_POLICIES=DER:30:00 ca empty-policies root ca_raw_policies
    NAME_CONSTRAINTS='permitted;DNS:example.com, permitted;dirName:permitted_dn' \
        ca names root ca_names
    NAME_CONSTRAINTS=DER:05:00 ca bad-names root ca_names
    leaves bad-constraints policy
    leaves bad-policies policy
    leaves empty-policies policy
    leaves names none
    leaves bad-names none

    explicit='policyConstraints = critical, requireExplicitPolicy:0'
    policy_ca listed root $A
    leaves listed policy other any
    leaves require0 other any
    policy_ca any root $any "$explicit"
    leaves any policy any none
    policy_ca both root "$A, $B" "$explicit"
    policy_ca both-sub both $B
    leaves both-sub policy other
    policy_ca map root $A "$explicit" "policyMappings = critical, $A:$B"
    leaves map policy other any
    policy_ca any-map root $any "$explicit" "policyMappings = critical, $A:$B"
    leaves any-map other
    policy_ca map-chain map $B "policyMappings = critical, $B:$A"
    leaves map-chain policy other
    for skip in 0 1; do
        policy_ca "inhibit-map$skip" root $A "$explicit, inhibitPolicyMapping:$skip"
        policy_ca "inhibit-map$skip-map" "inhibit-map$skip" $A "policyMappings = critical, $A:$B"
        leaves "inhibit-map$skip-map" policy other
        policy_ca "inhibit-any$skip" root $A "$explicit" "inhibitAnyPolicy = critical, $skip"
        leaves "inhibit-any$skip" policy any
    done
    policy_ca inhibit-any1-sub inhibit-any1 $any
    new_key inhibit-any0-self
    issue inhibit-any0-self "Checks inhibit-any0 $tree" inhibit-any0-self inhibit-any0 \
        "x_${tree}_inhibit-any1-sub"
    leaves inhibit-any0-self policy any
    leaves inhibit-any1-sub policy any
    policy_ca map-to-any root $A "policyMappings = critical, $A:$any"
    policy_ca map-from-any root "$A, $any" "policyMappings = critical, $any:$B"
    policy_ca bad-mappings root $A 'policyMappings = critical, DER:05:00'
    policy_ca bad-inhibit-any root $A 'inhibitAnyPolicy = critical, DER:05:00'
    for name in map-to-any map-from-any bad-mappings bad-inhibit-any; do
        leaves "$name" policy
    done

    ca path0 root ca_path
    leaves path0 none
    ca path0-sub path0 ca
    leaves path0-sub none
    new_key path0-self
    issue path0-self "Checks path0 $tree" path0-self path0 ca
    leaves path0-self none
    PATH_LENGTH=1 ca path1 root ca_path
    PATH_LENGTH=5 ca path1-sub path1 ca_path
    leaves path1-sub none
    ca path1-sub-sub path1-sub ca
    leaves path1-sub-sub none

    ca no-certsign root ca_usage
    ca no-keyusage root ca_no_usage
    KEY_USAGE=DER:05:00 ca bad-keyusage root ca_usage
    leaves no-certsign none
    leaves no-keyusage none
    leaves bad-keyusage none

    # sha256WithRSAEncryption with NULL, ecdsa-with-SHA256 without parameters
    same=06092a864886f70d01010b0500 other=06092a864886f70d01010b
    [ "$tree" = p256 ] && same=06082a8648ce3d040302 other=06082a8648ce3d0403020500
    issue plain-leaf-resigned leaf.example.com leaf plain none
    resign plain-leaf-resigned plain "$same"
    digest=sha384 issue plain-leaf-other-hash leaf.example.com leaf plain none
    resign plain-leaf-other-hash plain "$same"
    issue plain-leaf-other-null leaf.example.com leaf plain none
    resign plain-leaf-other-null plain "$other"

    verify accept require0-leaf-policy require0
    verify refuse require0-leaf-none require0
    verify refuse require0-leaf-bare require0
    # RFC 5280 6.1.5 (a): the end entity lowers the counter as well.
    verify accept skip1-leaf-policy skip1
    verify refuse skip1-leaf-none skip1
    verify accept skip2-leaf-none skip2
    verify accept skip256-leaf-none skip256
    verify accept skip1-sub-leaf-policy skip1 skip1-sub
    verify refuse skip1-sub-leaf-none skip1 skip1-sub
    verify accept skip1-larger-leaf-policy skip1 skip1-larger
    verify refuse skip1-larger-leaf-none skip1 skip1-larger
    verify accept plain-leaf-none plain
    verify refuse plain-leaf-own plain
    verify refuse plain-require0-leaf-policy plain plain-require0
    verify refuse bad-constraints-leaf-policy bad-constraints
    verify refuse bad-policies-leaf-policy bad-policies
    verify accept empty-policies-leaf-policy empty-policies
    verify accept names-leaf-none names
    verify refuse bad-names-leaf-none bad-names

    verify accept listed-leaf-policy listed
    verify accept listed-leaf-other listed
    verify refuse require0-leaf-other require0
    verify accept require0-leaf-any require0
    verify accept any-leaf-policy any
    verify accept any-leaf-any any
    verify refuse any-leaf-none any
    verify accept both-sub-leaf-other both both-sub
    verify refuse both-sub-leaf-policy both both-sub
    verify refuse map-leaf-policy map
    verify accept map-leaf-other map
    verify accept map-leaf-any map
    verify accept any-map-leaf-other any-map
    verify accept map-chain-leaf-policy map map-chain
    verify refuse map-chain-leaf-other map map-chain
    verify refuse inhibit-map0-map-leaf-policy inhibit-map0 inhibit-map0-map
    verify refuse inhibit-map0-map-leaf-other inhibit-map0 inhibit-map0-map
    verify refuse inhibit-map1-map-leaf-policy inhibit-map1 inhibit-map1-map
    verify accept inhibit-map1-map-leaf-other inhibit-map1 inhibit-map1-map
    verify accept inhibit-any0-leaf-policy inhibit-any0
    verify refuse inhibit-any0-leaf-any inhibit-any0
    # RFC 5280 6.1.3 (d) (2): anyPolicy of a self-issued CA counts all the same.
    verify accept inhibit-any0-self-leaf-policy inhibit-any0 inhibit-any0-self
    verify refuse inhibit-any0-self-leaf-any inhibit-any0 inhibit-any0-self
    verify accept inhibit-any1-leaf-any inhibit-any1
    verify accept inhibit-any1-sub-leaf-policy inhibit-any1 inhibit-any1-sub
    verify refuse inhibit-any1-sub-leaf-any inhibit-any1 inhibit-any1-sub
    verify refuse map-to-any-leaf-policy map-to-any
    verify refuse map-from-any-leaf-policy map-from-any
    verify refuse bad-mappings-leaf-policy bad-mappings
    verify refuse bad-inhibit-any-leaf-policy bad-inhibit-any

    verify accept path0-leaf-none path0
    # RFC 5280 4.2.1.9: the last certificate does not count, even if it is a CA.
    verify accept path0-sub path0
    verify refuse path0-sub-leaf-none path0 path0-sub
    verify accept path0-self-leaf-none path0 path0-self
    verify accept path1-sub-leaf-none path1 path1-sub
    verify refuse path1-sub-sub-leaf-none path1 path1-sub path1-sub-sub
    verify_below accept path0 path0-leaf-none
    verify_below refuse path0 path0-sub-leaf-none path0-sub
    verify_below accept path1 path1-sub-leaf-none path1-sub
    verify_below refuse path1 path1-sub-sub-leaf-none path1-sub path1-sub-sub
    verify accept no-keyusage-leaf-none no-keyusage
    verify refuse no-certsign-leaf-none no-certsign
    verify refuse bad-keyusage-leaf-none bad-keyusage
    verify accept plain-leaf-resigned plain
    verify refuse plain-leaf-other-hash plain
    verify refuse plain-leaf-other-null plain

    name_constraints
    critical_extensions
    several_paths
done

tree=p256
dir="$out/p256"
utf8=0x2000 printable=0x2 bmp=0x800
new_key dn
name dn-base $utf8 "/O=Example Org/CN=Name Test"
name dn-printable $printable "/O=Example Org/CN=Name Test"
name dn-spacing $utf8 "/O=EXAMPLE  org/CN= name   test "
name dn-other $utf8 "/O=Example Org/CN=Name Test 2"
name dn-short $utf8 "/O=Example Org"
name dn-order $utf8 "/CN=Name Test/O=Example Org"
name dn-accent $utf8 "/O=Example Org/CN=Náme Test"
name dn-accent-bmp $bmp "/O=Example Org/CN=Náme Test"
name dn-set $utf8 "/CN=Name+OU=Unit"
name dn-set-spacing $utf8 "/CN=Name   +OU=Unit"
name dn-set-other $utf8 "/CN=Name+OU=Other"

same_name accept dn-base dn-base
same_name accept dn-base dn-printable
same_name accept dn-base dn-spacing
same_name refuse dn-base dn-other
same_name refuse dn-base dn-short
same_name refuse dn-base dn-order
same_name refuse dn-base dn-accent
# OpenSSL converts both to UTF-8. The crate leaves names outside ASCII undecided.
same_name accept dn-accent dn-accent-bmp
same_name accept dn-set dn-set-spacing
same_name refuse dn-set dn-set-other
