ARG target_base_image=gcr.io/oss-fuzz-base/base-builder:latest
FROM ${target_base_image}

COPY --from=oss-crs-deps:latest /usr/local/bin/libCRS /usr/local/bin/libCRS
COPY src/ /opt/crs-resource-oracle/src/

RUN chmod +x /opt/crs-resource-oracle/src/static_sink_scanner.py
