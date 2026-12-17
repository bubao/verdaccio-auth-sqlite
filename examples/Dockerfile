FROM verdaccio/verdaccio:6

# 安装认证插件（npm 发布版）。若使用未发布的本地版本，可改为：
#   COPY --chown=verdaccio:verdaccio . /plugin
#   RUN cd /plugin && npm install && npm run build && npm install -g /plugin
USER root
RUN npm install -g verdaccio-auth-sqlite
USER verdaccio
