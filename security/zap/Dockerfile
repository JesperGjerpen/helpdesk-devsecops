FROM zaproxy/zap-stable@sha256:7840969c7c9fead565bf9734b12f49f6886db90b1d35b1f74d79710bbd081dab

USER root

RUN mkdir -p /opt/zap-drivers \
    && unzip -p /zap/plugin/webdriverlinux-release-168.zap \
       webdriver/linux/64/geckodriver \
       > /opt/zap-drivers/geckodriver \
    && chown -R root:root /opt/zap-drivers \
    && chmod 755 /opt/zap-drivers \
    && chmod 755 /opt/zap-drivers/geckodriver \
    && /opt/zap-drivers/geckodriver --version

USER zap