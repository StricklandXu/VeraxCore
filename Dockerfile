FROM golang:1.26.1-bookworm AS build
ARG GOPROXY=https://proxy.golang.org,direct
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN go build -trimpath -o /out/ ./cmd/verax-threat-run ./cmd/verax-p7-compare ./cmd/verax-threat-review-web ./cmd/verax-threat-review-api

FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1
COPY --from=build /out/ /usr/local/bin/
COPY configs/ /app/configs/
COPY scripts/ /app/scripts/
WORKDIR /work
USER 65532:65532
EXPOSE 8766/tcp 8767/tcp
CMD ["verax-threat-run", "-h"]
