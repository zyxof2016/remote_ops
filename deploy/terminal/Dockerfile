FROM alpine:3.23@sha256:fd791d74b68913cbb027c6546007b3f0d3bc45125f797758156952bc2d6daf40
COPY --chmod=0555 ttyd /usr/local/bin/ttyd
USER 65534:65534
WORKDIR /tmp
ENV HOME=/tmp PAGER=cat
ENTRYPOINT ["/usr/local/bin/ttyd","-i","/run/session/term.sock","-W","-o","-m","1","/bin/ash"]
