#!/usr/bin/env bash
# Experimental inputs. Make 4.4.1 has an expired historical certification.
set -euo pipefail
umask 077
dest=$(realpath "$1")
catalog=$(realpath "$2")
keys=$catalog/keys
export GNUPGHOME
GNUPGHOME=$(mktemp -d)
trap 'rm -rf -- "$GNUPGHOME"' EXIT
cd "$dest"
for pkg in e2fsprogs binutils make; do
  case $pkg in
    e2fsprogs)
      url=https://www.kernel.org/pub/linux/kernel/people/tytso/e2fsprogs/v1.47.4/e2fsprogs-1.47.4.tar.xz
      sig=${url%.xz}.sign
      signer=2B69B954DBFE0879288137C9F2F95956950D81A3
      primary=3AB057B7E78D945C8C5591FBD36F769BC11804F0 ;;
    binutils)
      url=https://sourceware.org/pub/binutils/releases/binutils-2.47.tar.xz
      sig=$url.sig
      signer=3A24BC1E8FB409FA9F14371813FCEF89DD9E3C4F
      primary=$signer ;;
    make)
      url=https://ftp.gnu.org/gnu/make/make-4.4.1.tar.gz
      sig=$url.sig
      signer=B2508A90102F8AE3B12A0090DEACCAAEDB78137A
      primary=6D4EEB02AD834703510B117680CB727A20C79BB2 ;;
  esac
  for input in "$url" "$sig"; do
    file=${input##*/}
    # CI supplies an empty source directory. Local replay may supply the same bytes.
    if [[ ! -f $file ]]; then
      curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --connect-timeout 15 --max-time 120 --retry 2 --max-filesize 33554432 --output "$file" "$input"
    fi
  done
  file=${url##*/}; signature=${sig##*/}
  pin=$(sed -nE 's/^[[:space:]]*sha256 = "([0-9a-f]{64})";$/\1/p' "$catalog/recipes/packages/$pkg/releases.srx")
  [[ $pin =~ ^[0-9a-f]{64}$ ]]
  printf '%s  %s\n' "$pin" "$file" | sha256sum -c -
  sha256sum -- "$file" "$signature"
  gpg --no-options --batch --dearmor --output "$GNUPGHOME/$pkg.gpg" "$keys/$pkg.asc"
  if [[ $pkg == make ]]; then
    printf '%s  %s\n' dd16fb1d67bfab79a72f5e8390735c49e3e8e70b4945a15ab1f81ddb78658fb3 "$file" \
      b0085e6c3f9a7461e739786a8d28dec9aeb090335bb8818e42b497fdeb73b929 "$signature" | sha256sum -c -
  fi
  status=$GNUPGHOME/status
  if [[ $pkg == e2fsprogs ]]; then
    xz -dc -- "$file" | gpgv --status-fd=1 --keyring "$GNUPGHOME/$pkg.gpg" "$signature" - > "$status"
  else
    gpgv --status-fd=1 --keyring "$GNUPGHOME/$pkg.gpg" "$signature" "$file" > "$status"
  fi
  cat "$status"
  awk -v s="$signer" -v p="$primary" '$2=="VALIDSIG" {total++; if ($3==s && $NF==p) match_count++} END {exit !(total==1 && match_count==1)}' "$status"
  if grep -Eq '^\[GNUPG:\] (BADSIG|ERRSIG|NO_PUBKEY|REVKEYSIG|EXPSIG) ' "$status"; then exit 1; fi
  if [[ $pkg == make ]]; then
    grep -q '^\[GNUPG:\] EXPKEYSIG DEACCAAEDB78137A ' "$status"
    echo 'GNU Make 4.4.1: historical source for this experiment only; release qualification remains open.'
  else
    grep -q '^\[GNUPG:\] GOODSIG ' "$status"
    if grep -q '^\[GNUPG:\] EXPKEYSIG ' "$status"; then exit 1; fi
  fi
done
