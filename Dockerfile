FROM ubuntu:24.04 AS build

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    libssl-dev \
    libcpp-httplib-dev \
    nlohmann-json3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /project

COPY CMakeLists.txt ./
COPY src ./src

RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build -j2

FROM ubuntu:24.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 \
    libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=build /project/build/local_vault /app/local_vault
COPY web /app/web

RUN mkdir -p /data \
    && chown -R 10001:10001 /app /data

USER 10001:10001

ENV APP_BIND=0.0.0.0 \
    APP_PORT=8080 \
    APP_DATA_DIR=/data \
    APP_WEB_DIR=/app/web

EXPOSE 8080

CMD ["/app/local_vault"]

