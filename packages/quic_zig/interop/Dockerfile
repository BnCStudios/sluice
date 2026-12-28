# The Zig QUIC engine as an endpoint of the QUIC Interop Runner. The context is
# a directory with quic-interop, built for x86_64-linux-musl, and run_endpoint.sh.
FROM martenseemann/quic-network-simulator-endpoint:latest
COPY quic-interop /quic-interop
COPY run_endpoint.sh /run_endpoint.sh
RUN chmod +x /quic-interop /run_endpoint.sh
ENTRYPOINT [ "/run_endpoint.sh" ]
