# Disposable test image: one Arch-based distribution with DotDoctor installed
# from a locally built wheel. pacman here changes only this image.
ARG BASE=archlinux:latest
FROM ${BASE}

# EndeavourOS and Garuda publish no image: they are built as Arch plus their
# repositories and default tools (flavor.sh). Empty for distributions with an image.
ARG FLAVOR=
COPY flavor.sh /tmp/flavor.sh
RUN pacman-key --init >/dev/null 2>&1 && pacman-key --populate >/dev/null 2>&1 \
    && sh /tmp/flavor.sh "$FLAVOR" && rm /tmp/flavor.sh

RUN pacman -Syu --noconfirm --needed python sudo pacman-contrib fakeroot util-linux glibc-locales \
    && pacman -Scc --noconfirm

# Some images (CachyOS) delete documentation behind pacman's back. Reinstall what
# pacman reports as missing, so audits see an installed system, not the image's trim.
RUN missing="$(pacman -Qkq 2>/dev/null | cut -d' ' -f1 | sort -u)" \
    && if [ -n "$missing" ]; then pacman -S --noconfirm $missing && pacman -Scc --noconfirm; fi

RUN useradd -m tester \
    && useradd -m admin \
    && echo "admin ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/admin

COPY *.whl /tmp/wheel/
RUN python -m venv /opt/dotdoctor \
    && /opt/dotdoctor/bin/pip install --quiet --disable-pip-version-check /tmp/wheel/*.whl \
    && ln -s /opt/dotdoctor/bin/dotdoctor /usr/local/bin/dotdoctor \
    && rm -rf /tmp/wheel

COPY scenario.py /usr/local/lib/envtest/scenario.py
ENTRYPOINT ["python", "/usr/local/lib/envtest/scenario.py"]
