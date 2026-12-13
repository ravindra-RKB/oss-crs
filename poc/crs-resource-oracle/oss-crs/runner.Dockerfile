ARG base_runner_image=gcr.io/oss-fuzz-base/base-runner:latest
FROM ${base_runner_image}

COPY --from=oss-crs-deps:latest /usr/local/bin/libCRS /usr/local/bin/libCRS
COPY src/ /opt/crs-resource-oracle/src/

WORKDIR /opt/crs-resource-oracle
CMD ["python3", "-m", "src.oracle_harness"]
