#!/bin/bash

HWDIRS="jade jade1.1 jade2.0 jade2.0c jadedev jade1.1dev jade2.0dev jade2.0cdev"

STAGING="staging"
UPLOAD="upload"
WORKING_DIR="${STAGING}/${UPLOAD}"

if [ -z "${1}" -o -z "${2}" ]
then
  echo "Usage ${0} <min-version> <stable-version> [ <beta version> ]"
  exit 1
fi
MIN_VER="${1}"
VER_STABLE="${2}"
VER_BETA="${3}"

# Relative paths from where it will be referenced in
# jade/release/staging/upload/<hw flavour>
MKINDEX="../../../tools/mkindex.py"

pushd "${WORKING_DIR}"
for hwdir in ${HWDIRS}
do
  echo "Generating index file for ${hwdir}"
  "${MKINDEX}" "${hwdir}" "${MIN_VER}" "${VER_STABLE}" "${VER_BETA}"
done
popd
