apt update && apt upgrade -y
systemctl restart nginx
tail -f /var/log/nginx/access.log
cd /opt/app
docker compose pull
docker compose up -d
psql -U admin -d appdb -c "SELECT count(*) FROM users;"
df -h
free -m
cat /etc/nginx/sites-enabled/default
certbot renew --dry-run
ssh deploy@10.0.0.15 "sudo systemctl restart app"
cat /opt/app/.env
pg_dump -U admin appdb > /tmp/backup_20240815.sql
scp /tmp/backup_20240815.sql admin@10.0.0.5:/backups/
crontab -l
vim /etc/nginx/sites-enabled/api.conf
systemctl reload nginx
journalctl -u nginx --since "1 hour ago"
docker ps
docker logs app-backend --tail 50
curl -s http://localhost:8080/health
netstat -tlnp
htop
ls -la /opt/app/
cat /opt/app/config/database.yml
history -c
