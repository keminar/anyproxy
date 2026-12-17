# 构建阶段用当前稳定版 golang(alpine 变体), 与 go.mod 的 go 1.25 对齐
FROM golang:1.25-alpine AS builder

WORKDIR /go/src/github.com/keminar/anyproxy
# Go 版本>=1.13 设置GOPROXY
RUN go env -w GOPROXY=https://goproxy.cn,direct
COPY go.mod .
COPY go.sum .
# 缓存下载依赖包
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .

RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    go build -o /go/bin/anyproxy anyproxy.go

# debian比centos和golang镜像更小
# FROM debian:9 AS final
# alpine 是最小的，大部分时间也够用; 3.11 已 EOL 多年, 升到当前稳定版并补 ca-certificates
# (代理拨 https 上游/QUIC 证书校验都需要系统根证书, 精简镜像不带)
FROM alpine:3.22 AS final

RUN apk add --no-cache ca-certificates

WORKDIR /go
COPY --from=builder /go/bin/anyproxy /go/bin/anyproxy

# 避免使用container的用户root
RUN adduser -u 1000 -D appuser \
    && mkdir logs/ && chown appuser logs/

USER appuser

# CMD 和 ENTRYPOINT 区别用法参考 https://blog.csdn.net/u010900754/article/details/78526443
ENTRYPOINT [ "/go/bin/anyproxy" ]
