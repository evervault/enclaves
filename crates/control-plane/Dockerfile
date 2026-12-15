FROM amazonlinux:2023
RUN dnf -y upgrade --releasever=latest && \
    dnf -y install --releasever=latest aws-nitro-enclaves-cli && \
    dnf clean all && \
    rm -rf /var/cache/dnf

COPY ./control-plane .
RUN chmod a+x ./control-plane

COPY ./scripts/health-check.sh .
COPY ./scripts/start-cage.sh .
RUN chmod a+x ./start-cage.sh

EXPOSE 443
ENTRYPOINT ["./start-cage.sh"]
