# 0005 — Runtime revision from a Docker build argument

## Context
`/api/health` should report which commit is running. The production image is built from a source tree that may not contain `.git`, so the running process cannot ask Git.

## Decision
The Dockerfile takes `BUILD_VERSION` and `BUILD_REVISION` build arguments. The revision is written to the OCI `org.opencontainers.image.revision` label and exposed to the process as `CERTSCOPE_BUILD_REVISION`, which `lib/version.ts` reads. A build without the argument reports `local`; a non-Docker run reports `unknown`.

## Consequences
The revision is only as trustworthy as the build that sets it. A deployment should pass the exact commit SHA and compare the image label with `/api/health` after rollout.
