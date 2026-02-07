FROM python:3.11-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive
ENV COWRIE_HOME=/cowrie

# System deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    libssl-dev \
    libffi-dev \
    build-essential \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

# Create cowrie user
RUN groupadd -r cowrie && useradd -r -g cowrie -d ${COWRIE_HOME} -s /bin/bash cowrie

# Clone Cowrie
RUN git clone --depth 1 https://github.com/cowrie/cowrie.git ${COWRIE_HOME}

WORKDIR ${COWRIE_HOME}

# Install Cowrie as a package + deps
RUN pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir bcrypt && \
    pip install --no-cache-dir -e .

# Create directories
RUN mkdir -p \
    var/log/cowrie \
    var/lib/cowrie/tty \
    var/lib/cowrie/downloads \
    etc \
    honeyfs \
    txtcmds

# Fix permissions
RUN chown -R cowrie:cowrie ${COWRIE_HOME}

# Remove build deps to save space
RUN apt-get purge -y build-essential python3-dev && \
    apt-get autoremove -y && \
    rm -rf /var/lib/apt/lists/*

USER cowrie

EXPOSE 2222

CMD ["twistd", "-n", "--umask=0022", "-l", "-", "cowrie"]
