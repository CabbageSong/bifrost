# ==============================================================================
# dsh-webrtc-server 跨平台交叉编译容器 (支持 ARM64 宿主机直跑，交叉编译 AMD64 二进制)
# 基底镜像: golang:1.22-bookworm (ARM64 原生运行，零 QEMU 开销)
# ==============================================================================
FROM docker.io/library/golang:1.22-bookworm

# 避免 apt-get 交互提示
ENV DEBIAN_FRONTEND=noninteractive

# 安装 AMD64 交叉编译工具链与基础编译组件
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        gcc-x86-64-linux-gnu \
        g++-x86-64-linux-gnu \
        binutils-x86-64-linux-gnu \
        libc6-dev-amd64-cross \
        make \
        file \
        git \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# 预设交叉编译环境变量
ENV GOOS=linux \
    GOARCH=amd64 \
    CC=x86_64-linux-gnu-gcc \
    CXX=x86_64-linux-gnu-g++ \
    CGO_ENABLED=0

# 复制编译入口脚本
COPY builder-entrypoint.sh /usr/local/bin/builder-entrypoint.sh
RUN chmod +x /usr/local/bin/builder-entrypoint.sh

# 挂载工作目录
WORKDIR /workspace

# 默认执行交叉编译入口脚本（若传入命令则直接执行该命令）
ENTRYPOINT ["/usr/local/bin/builder-entrypoint.sh"]
