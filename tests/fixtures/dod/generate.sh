#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 U.S. Federal Government (in countries where recognized)
#
# Makes the test certificates for src/dod/validation.rs in rsa2048/ (RSA 2048 with
# SHA-256), p384/ (P-384 with SHA-384), p256/ and policies/ (P-256 with SHA-256). Needs
# perl and OpenSSL 3.4 or newer. The private keys stay in a temporary directory that is
# deleted at the end, so a new run replaces every file.
#
# Policy numbers below are the last arc of 2.16.840.1.101.2.1.11: 18 = medium-2048
# (software, deprecated), 19 = mediumHardware-2048 (deprecated), 36 = mediumNPE-112,
# 39 = medium-112, 42 to 44 = mediumHardware-112, -128, -192, 59 = admin.
#
#   root.pem                   self-signed root
#   issuing.pem                issuing CA with the extensions of the DoD issuing CAs:
#                              pathlen:0, requireExplicitPolicy:0, policies 36 and 42
#   leaf.pem                   issued by issuing.pem, policy 36, as all leaves here
#   issuing-plain.pem          issuing CA without policy constraints
#   leaf-plain.pem             issued by issuing-plain.pem, with a DoD policy
#   leaf-expired.pem           like leaf-plain.pem, not valid after 2021-01-01
#   leaf-foreign-key.pem       names issuing-plain.pem as issuer, signed with another key
#   self-signed.pem            self-signed end-entity certificate with a DoD policy
#   root-copy.pem              name and serial number of root.pem, another key
#   issuing-plain-by-copy.pem  like issuing-plain.pem, signed by root-copy.pem
#   issuing-plain-tampered.pem issuing-plain.pem with one changed byte (serial number)
#
# In p256/, for the limits of the path:
#
#   cas.pem                    nine CAs, each issued by the one before, the first by root.pem
#   leaf-10.pem, leaf-11.pem   end of a chain of 10 and of 11 certificates
#   loop-cas.pem, leaf-loop.pem  two CAs that issued each other, and a leaf below them
#   leaf-below-leaf.pem        issued by leaf-10.pem, which is no CA
#   issuing-expired.pem        CA below root.pem, not valid after 2021-01-01
#   leaf-below-expired.pem     issued by issuing-expired.pem
#
# In policies/, for the policies that count along the path. No CA requires an explicit
# policy, so only src/dod judges them:
#
#   root.pem                   anchor of all chains, policy 36 only
#   <name>.pem                 a leaf and the CA certificates above it, without the root:
#   leaf-<n>                   leaf with the policy <n>, CA with every number above
#   leaf-none, leaf-any        the same CA, leaf without policies or with anyPolicy only
#   exceeds-issuer             leaf 36 and 42, CA 36
#   exceeds-upper-ca           leaf 36 and 42, issuing CA 36 and 42, CA above it 36
#   issuer-without-policies    leaf 36, CA without policies
#   any-policy                 leaf 42, issuing CA anyPolicy, CA above it 42
#   any-policy-inhibited       the same, CA above it 42 with inhibitAnyPolicy:0
#   mapped                     leaf 36, 39 and 42, CA the same, and maps 42 to 39
#   mapped-by-upper-ca         the same, but the CA above the issuing CA maps
#   any-policy-mapped          leaf 36, 39 and 42, CA anyPolicy, and maps 39 to 42
#   root-inhibits-any-policy.pem  another anchor, with inhibitAnyPolicy:0, for the next one
#   any-policy-root-inhibited  leaf 42, CA anyPolicy
#
# genuine/ holds public issuing CA certificates of the DoD PKI, taken from the bundle
# unclass-certificates_pkcs7_DoD.zip, v5.14. This script does not touch them.

set -euo pipefail

out="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cat > "$work/ext.cnf" <<'CNF'
[root]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[issuing]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = hash
certificatePolicies = 2.16.840.1.101.2.1.11.36, 2.16.840.1.101.2.1.11.42
policyConstraints = requireExplicitPolicy:0

[issuing_plain]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = hash
certificatePolicies = 2.16.840.1.101.2.1.11.36, 2.16.840.1.101.2.1.11.42

[chain_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
certificatePolicies = 2.16.840.1.101.2.1.11.36

[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
certificatePolicies = 2.16.840.1.101.2.1.11.36
CNF

# For policies/: the sections <name> (CA) and leaf_<name>
arc=2.16.840.1.101.2.1.11
policy_sections() { # name policies [extension line]
    cat >> "$work/ext.cnf" <<CNF

[$1]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
${2:+certificatePolicies = $2}
${3:-}

[leaf_$1]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
${2:+certificatePolicies = $2}
CNF
}
all=""
for n in 18 19 36 39 42 43 44 59; do
    policy_sections "$n" "$arc.$n"
    all="$all${all:+, }$arc.$n"
done
policy_sections all "$all"
policy_sections none ""
policy_sections any 2.5.29.32.0
policy_sections 36_42 "$arc.36, $arc.42"
policy_sections inhibit "$arc.42" "inhibitAnyPolicy = critical, 0"
policy_sections 36_39_42 "$arc.36, $arc.39, $arc.42"
policy_sections mapping "$arc.36, $arc.39, $arc.42" "policyMappings = $arc.42:$arc.39"
policy_sections any_mapping 2.5.29.32.0 "policyMappings = $arc.39:$arc.42"

new_key() { # tree name
    case "$1" in
        rsa2048) openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/$2.key" ;;
        p384) openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$work/$2.key" ;;
        p256) openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/$2.key" ;;
    esac
}

# Signs <cn> with the key <key>. <ca> is the certificate that supplies the issuer name,
# or "self".
issue() { # out cn key ca ca_key serial section not_after
    openssl req -new -key "$work/$3.key" -out "$work/req.pem" \
        -subj "/C=US/O=EST Test Organization/OU=DoD Chain Test/CN=$2"
    if [ "$4" = self ]; then
        signer=(-signkey "$work/$5.key")
    else
        signer=(-CA "$4" -CAkey "$work/$5.key")
    fi
    openssl x509 -req -in "$work/req.pem" -out "$1" "${signer[@]}" "-$digest" \
        -set_serial "$6" -extfile "$work/ext.cnf" -extensions "$7" \
        -not_before 20200101000000Z -not_after "$8" 2>/dev/null
}

for tree in rsa2048 p384; do
    dir="$out/$tree"
    mkdir -p "$dir"
    digest=sha256
    [ "$tree" = p384 ] && digest=sha384
    for key in root issuing plain leaf other; do
        new_key "$tree" "$key"
    done
    end=21191231235959Z
    root_cn="Test Root $tree"
    plain_cn="Test Issuing CA plain $tree"

    issue "$dir/root.pem" "$root_cn" root self root 0x1001 root $end
    issue "$dir/issuing.pem" "Test Issuing CA $tree" issuing "$dir/root.pem" root 0x1002 issuing $end
    issue "$dir/issuing-plain.pem" "$plain_cn" plain "$dir/root.pem" root 0x1003 issuing_plain $end
    issue "$dir/leaf.pem" "leaf.example.mil" leaf "$dir/issuing.pem" issuing 0x2001 leaf $end
    issue "$dir/leaf-plain.pem" "leaf-plain.example.mil" leaf "$dir/issuing-plain.pem" plain 0x2002 leaf $end
    issue "$dir/leaf-expired.pem" "leaf-expired.example.mil" leaf "$dir/issuing-plain.pem" plain 0x2003 leaf 20210101000000Z

    issue "$dir/self-signed.pem" "self-signed.example.mil" other self other 0x3001 leaf $end
    issue "$dir/root-copy.pem" "$root_cn" other self other 0x1001 root $end
    issue "$dir/issuing-plain-by-copy.pem" "$plain_cn" plain "$dir/root-copy.pem" other 0x1003 issuing_plain $end

    # A CA certificate of the same name, only to supply the issuer name for the leaf.
    issue "$work/plain-other.pem" "$plain_cn" other self other 0x1003 issuing_plain $end
    issue "$dir/leaf-foreign-key.pem" "leaf-foreign-key.example.mil" leaf "$work/plain-other.pem" other 0x2004 leaf $end

    openssl x509 -in "$dir/issuing-plain.pem" -outform der -out "$work/plain.der"
    perl -0777 -pe 's/\x02\x02\x10\x03/\x02\x02\x10\x04/' "$work/plain.der" > "$work/tampered.der"
    openssl x509 -inform der -in "$work/tampered.der" -out "$dir/issuing-plain-tampered.pem"
done

dir="$out/p256"
mkdir -p "$dir"
digest=sha256
end=21191231235959Z
past=20210101000000Z
for key in root ca1 ca2 ca3 ca4 ca5 ca6 ca7 ca8 ca9 loop1 loop2 leaf; do
    new_key p256 "$key"
done

issue "$dir/root.pem" "Test Root p256" root self root 0x1001 root $end
cp "$dir/root.pem" "$work/ca0.pem"
cp "$work/root.key" "$work/ca0.key"
: > "$dir/cas.pem"
for i in 1 2 3 4 5 6 7 8 9; do
    issue "$work/ca$i.pem" "Test CA $i p256" "ca$i" "$work/ca$((i - 1)).pem" "ca$((i - 1))" "0x110$i" chain_ca $end
    cat "$work/ca$i.pem" >> "$dir/cas.pem"
done
issue "$dir/leaf-10.pem" "leaf-10.example.mil" leaf "$work/ca8.pem" ca8 0x2101 leaf $end
issue "$dir/leaf-11.pem" "leaf-11.example.mil" leaf "$work/ca9.pem" ca9 0x2102 leaf $end
issue "$dir/leaf-below-leaf.pem" "leaf-below-leaf.example.mil" leaf "$dir/leaf-10.pem" leaf 0x2103 leaf $end

issue "$work/loop1-self.pem" "Test Loop CA 1 p256" loop1 self loop1 0x1201 chain_ca $end
issue "$work/loop2.pem" "Test Loop CA 2 p256" loop2 "$work/loop1-self.pem" loop1 0x1202 chain_ca $end
issue "$work/loop1.pem" "Test Loop CA 1 p256" loop1 "$work/loop2.pem" loop2 0x1203 chain_ca $end
cat "$work/loop1.pem" "$work/loop2.pem" > "$dir/loop-cas.pem"
issue "$dir/leaf-loop.pem" "leaf-loop.example.mil" leaf "$work/loop1.pem" loop1 0x2104 leaf $end

issue "$dir/issuing-expired.pem" "Test Issuing CA expired p256" ca1 "$dir/root.pem" root 0x1004 chain_ca $past
issue "$dir/leaf-below-expired.pem" "leaf-below-expired.example.mil" leaf "$dir/issuing-expired.pem" ca1 0x2105 leaf $end

dir="$out/policies"
mkdir -p "$dir"
for key in root root2 upper ca leaf; do
    new_key p256 "$key"
done
issue "$dir/root.pem" "Test Root policies" root self root 0x1001 36 $end
issue "$dir/root-inhibits-any-policy.pem" "Test Root inhibits any policy" root2 self root2 0x1001 inhibit $end

serial=100
# <upper section> is "-" for an issuing CA directly below the root.
policy_chain() { # name leaf_section ca_section upper_section [root root_key]
    serial=$((serial + 3))
    above="$dir/${5:-root}.pem"
    above_key="${6:-root}"
    if [ "$4" != - ]; then
        issue "$work/upper.pem" "Test Upper CA $1" upper "$above" root "$serial" "$4" $end
        above="$work/upper.pem"
        above_key=upper
    fi
    issue "$work/ca.pem" "Test Issuing CA $1" ca "$above" "$above_key" "$((serial + 1))" "$3" $end
    issue "$work/leaf.pem" "$1.example.mil" leaf "$work/ca.pem" ca "$((serial + 2))" "leaf_$2" $end
    cat "$work/leaf.pem" "$work/ca.pem" > "$dir/$1.pem"
    if [ "$4" != - ]; then
        cat "$work/upper.pem" >> "$dir/$1.pem"
    fi
}
for n in 18 19 36 39 42 43 44 59 none any; do
    policy_chain "leaf-$n" "$n" all -
done
policy_chain exceeds-issuer 36_42 36 -
policy_chain exceeds-upper-ca 36_42 36_42 36
policy_chain issuer-without-policies 36 none -
policy_chain any-policy 42 any 42
policy_chain any-policy-inhibited 42 any inhibit
policy_chain mapped 36_39_42 mapping -
policy_chain mapped-by-upper-ca 36_39_42 36_39_42 mapping
policy_chain any-policy-mapped 36_39_42 any_mapping -
policy_chain any-policy-root-inhibited 42 any - root-inhibits-any-policy root2
