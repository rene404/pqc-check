# Sourced by the lab scripts (cwd: lab/). Exports the client build settings
# for CLIENT_VERSION (default 10.6p2) from openssh/versions.txt: a source
# build (tarball SHA256) or a distribution build (pinned base image).
export CLIENT_VERSION=${CLIENT_VERSION:-10.6p2}
_entry=$(awk -v v="$CLIENT_VERSION" '$1==v {print $2, $3}' openssh/versions.txt)
[ -n "$_entry" ] || { echo "unknown CLIENT_VERSION $CLIENT_VERSION" >&2; exit 2; }
if [ "${_entry%% *}" = distro ]; then
  export CLIENT_DOCKERFILE=openssh/Dockerfile.distro CLIENT_BASE_IMAGE=${_entry#* } CLIENT_SHA256=
else
  export CLIENT_SHA256=${_entry%% *}
  unset CLIENT_DOCKERFILE CLIENT_BASE_IMAGE
fi
unset _entry
