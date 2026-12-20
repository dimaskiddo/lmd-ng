# Builder Image
# ---------------------------------------------------
FROM golang:1.26-alpine AS go-builder

ARG VERSION=dev
ARG COMMIT=none

ENV GOTOOLCHAIN=local \
    ZIG_VERSION="0.15.2"

WORKDIR /usr/src/app

RUN apk upgrade --no-cache --update \
    && apk add --no-cache --update \
        bash \
        curl \
    && mkdir -p /usr/local/zig \
    && curl -SL -o /tmp/zig.tar.xz \
        https://oss.dimaskiddo.my.id/public.dimaskiddo.my.id/zig/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz \
    && tar -xf /tmp/zig.tar.xz -C /usr/local/zig --no-same-owner --strip-component 1 \
    && chmod 755 /usr/local/zig/zig \
    && rm -f /tmp/zig.tar.xz

ENV PATH=${PATH}:/usr/local/zig

COPY . ./

RUN go mod download \
    && ZIG_TARGET_LIBC=musl \
        CC="/usr/src/app/hack/zcc.sh" \
        CXX="/usr/src/app/hack/zcxx.sh" \
        CGO_ENABLED=1 \
        GOOS=linux \
        go build \
          -ldflags="-s -w -linkmode external -X main.version=${VERSION} -X main.commit=${COMMIT}" \
          -trimpath -a -o main ./cmd/lmd-ng

# The final image has no shell, so the folders and the container config are made here.
RUN mkdir -p \
      /out/app/logs \
      /out/app/certs \
      /out/app/sigs \
      /out/app/clamav \
      /out/app/quarantine \
      /out/data \
    && sed -e '/- "\/var\/www"/d' -e 's/"\/home"/"\/data"/' config.yaml.example > /out/config.yaml

# Final Image
# ---------------------------------------------------
FROM cgr.dev/chainguard/static:latest
LABEL maintainer="Dimas Restu H <drh.dimasrestu@gmail.com>"

ARG SERVICE_NAME="lmd-ng"

ENV PATH=/usr/local/${SERVICE_NAME}:${PATH}

WORKDIR /usr/local/${SERVICE_NAME}

COPY --from=go-builder --chown=0:0 /out/app ./
COPY --from=go-builder --chown=0:0 /out/data /data
COPY --from=go-builder --chown=0:0 --chmod=0755 /usr/src/app/main ./lmd-ng
COPY --from=go-builder --chown=0:0 --chmod=0600 /out/config.yaml ./config.yaml
COPY --from=go-builder --chown=0:0 --chmod=0644 /usr/src/app/LICENSE ./LICENSE
COPY --from=go-builder --chown=0:0 --chmod=0644 /usr/src/app/README.md ./README.md

# The scanner reads, quarantines and restores files of any owner.
USER 0:0

VOLUME ["/usr/local/lmd-ng/logs", "/usr/local/lmd-ng/certs", "/usr/local/lmd-ng/sigs", "/usr/local/lmd-ng/clamav", "/usr/local/lmd-ng/quarantine", "/data"]

CMD ["/usr/local/lmd-ng/lmd-ng", "daemon", "--config", "/usr/local/lmd-ng/config.yaml"]
