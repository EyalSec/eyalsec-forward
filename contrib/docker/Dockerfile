FROM python:3.13-slim
RUN pip install --no-cache-dir "eyalsec-forward[all]" \
    && useradd --system --create-home --home-dir /var/lib/eyalsec-forward forward
USER forward
ENV EYALSEC_FORWARD_STATE_FILE=/var/lib/eyalsec-forward/state.json
VOLUME /var/lib/eyalsec-forward
ENTRYPOINT ["eyalsec-forward"]
CMD ["run"]
