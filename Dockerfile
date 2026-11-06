# install syft
FROM alpine/curl AS syft_download
# latest as of writing
ENV SYFT_VERSION=v1.57.0
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin $SYFT_VERSION

# install grype
FROM alpine/curl AS grype_download
# latest as of writing
ENV GRYPE_VERSION=v0.121.2
RUN curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin $GRYPE_VERSION

# install deps
FROM python:3.15-alpine3.24 AS builder
RUN apk add --no-cache git
COPY requirements.txt requirements.txt
RUN pip install --no-cache-dir --prefer-binary --prefix=/install -r requirements.txt

FROM python:3.15-alpine3.24 AS runtime
ENV PYTHONUNBUFFERED=1
RUN apk add --no-cache nodejs npm git
# create user
RUN addgroup -S user && adduser -S -H -D -G user user
WORKDIR /app
# copy installed dependencies and code
COPY --from=builder /install /usr/local
COPY --chown=user:user src src
# copy anchore tools
COPY --from=syft_download /usr/local/bin/syft /usr/local/bin/syft
COPY --from=grype_download /usr/local/bin/grype /usr/local/bin/grype
# entrypoint
USER user
ENTRYPOINT ["python3", "src"]
CMD ["-h"]