# Named .sh, not .env: the repository ignores *.env, and an ignored file here is
# missing from every checkout but the one it was written on.
# Pinned build inputs for the bare-metal packages. Each download is checked
# against its sha256 before it is used; bump the version and the hashes together.
PBS_RELEASE=20261201
PBS_PYTHON=3.12.16
PBS_SHA256_x86_64=9c494efad4224aa6f6ed2e0083ff26abd2a743c6698451fd99758974b453a617
PBS_SHA256_aarch64=75e8448caee1ad84d8ed3b923e7f48046da746b5f944acc9ff0834b5d27d4f67
NFPM_VERSION=2.49.0
NFPM_SHA256_x86_64=2afaa5ffb5e3493402e31e7c67a5a1fb42133e3f66fc315ca0051934125561c7
NFPM_SHA256_aarch64=d4eee71839e92c68cbd3b101640bad32d2856fc551acae0635be9118e48c9d9c
