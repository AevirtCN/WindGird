import time
import json
import os
import random

# 模拟的本地缓存路径
CACHE_FILE = "features_cache.json"

class UploaderMVP:
    def __init__(self):
        self.upload_limit_per_minute = 5
        self.upload_count_this_minute = 0
        self.last_reset_time = time.time()
        self.cache = self.load_cache()

    def load_cache(self):
        if os.path.exists(CACHE_FILE):
            with open(CACHE_FILE, 'r') as f:
                return json.load(f)
        return []

    def save_cache(self):
        with open(CACHE_FILE, 'w') as f:
            json.dump(self.cache, f)

    def _check_rate_limit(self):
        now = time.time()
        if now - self.last_reset_time >= 60:
            self.upload_count_this_minute = 0
            self.last_reset_time = now
        
        if self.upload_count_this_minute >= self.upload_limit_per_minute:
            return False
        return True

    def upload(self, feature):
        if not self._check_rate_limit():
            print(f"[-] 触发限流！特征 {feature['id']} 已加密暂存至本地。当前缓存数: {len(self.cache)}")
            self.cache.append(feature)
            self.save_cache()
            return False

        print(f"[✔] 成功上传特征: {feature['id']} (当前分钟已传 {self.upload_count_this_minute+1} 次)")
        self.upload_count_this_minute += 1
        return True

    def flush_cache(self):
        if not self.cache:
            return
        print(f"\n[*] 尝试冲刷本地缓存 ({len(self.cache)} 条)...")
        self.cache.clear()
        self.save_cache()
        print("[✔] 缓存冲刷完毕！")

if __name__ == "__main__":
    up = UploaderMVP()
    print("[*] 模拟高频扫描，突然发现 8 个可疑样本...")
    for i in range(1, 9):
        feature = {"id": f"VIRUS-{i}", "hash": f"abc{i}", "score": random.uniform(0.1, 0.9)}
        up.upload(feature)
        time.sleep(0.5)
        
    print("\n[*] 模拟进入下一个时间窗口（冷却完毕）...")
    up.last_reset_time -= 61 
    up.flush_cache()
