# SK3010 Web 部署说明

## 运行模式

- 服务端：Linux + Docker
- Web 框架：Python Flask
- 数据库：MySQL `meal_recommendation`
- 客户端：Windows Chrome 浏览器访问 `http://192.168.100.100:5001`

## Docker 启动

```bash
cd /opt/data/web
docker compose up -d --build
docker ps
```

本项目使用 `network_mode: host`，容器通过 `127.0.0.1:3306` 访问 Linux 主机上的 MySQL。

## 本地进程启动

如果演示机暂未安装 Docker，可直接运行：

```bash
cd /opt/data/web
python3 app.py
```

## 演示账号

- 订餐人：登录页选择任意真实用户
- 商家：`merchant` / `merchant123`
- 管理员：`admin` / `admin123`
