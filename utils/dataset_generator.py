import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import random
import os

def generate_dataset(num_records=5000, output_file='dataset/siem_logs.csv'):
    # Ensure directory exists
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    
    # Base configuration
    protocols = ['TCP', 'UDP', 'ICMP']
    actions = ['Allow', 'Drop', 'Deny']
    
    # Generate some realistic looking IP addresses
    internal_ips = [f"192.168.1.{i}" for i in range(1, 100)]
    external_ips = [f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}" for _ in range(500)]
    
    common_ports = [80, 443, 22, 21, 25, 53, 3306, 8080]
    
    data = []
    start_time = datetime.now() - timedelta(days=7)
    
    for _ in range(num_records):
        # Time increment
        start_time += timedelta(seconds=random.randint(1, 60))
        
        # 80% normal traffic, 20% suspicious/attack traffic
        is_attack = random.random() < 0.2
        target_attack_type = 'Normal'
        
        if not is_attack:
            # Normal traffic profile
            src_ip = random.choice(internal_ips + external_ips)
            dst_ip = random.choice(internal_ips)
            src_port = random.randint(1024, 65535)
            dst_port = random.choice(common_ports)
            protocol = 'TCP' if dst_port in [80, 443, 22] else random.choice(protocols)
            action = 'Allow' if random.random() < 0.9 else 'Drop'
        else:
            # Attack profile
            attack_type = random.choice(['Port Scan', 'Brute Force', 'DDoS', 'SQL Injection'])
            target_attack_type = attack_type
            
            if attack_type == 'Port Scan':
                src_ip = random.choice(external_ips)
                dst_ip = random.choice(internal_ips)
                src_port = random.randint(1024, 65535)
                dst_port = random.randint(1, 1024) # Scanning low ports
                protocol = 'TCP'
                action = 'Drop'
                
            elif attack_type == 'Brute Force':
                src_ip = random.choice(external_ips)
                dst_ip = random.choice(internal_ips)
                src_port = random.randint(1024, 65535)
                dst_port = 22 # SSH brute force
                protocol = 'TCP'
                action = 'Drop' if random.random() < 0.8 else 'Allow'
                
            elif attack_type == 'SQL Injection':
                src_ip = random.choice(external_ips)
                dst_ip = random.choice(internal_ips)
                src_port = random.randint(1024, 65535)
                dst_port = 80 # Web traffic
                protocol = 'TCP'
                action = 'Allow' if random.random() < 0.3 else 'Drop' # WAF might catch it
                
            else: # DDoS
                src_ip = random.choice(external_ips)
                dst_ip = random.choice(internal_ips)
                src_port = random.randint(1024, 65535)
                dst_port = 80
                protocol = random.choice(['TCP', 'UDP', 'ICMP'])
                action = 'Drop'
                
        data.append({
            'Timestamp': start_time.strftime("%Y-%m-%d %H:%M:%S"),
            'Source IP': src_ip,
            'Destination IP': dst_ip,
            'Source Port': src_port,
            'Destination Port': dst_port,
            'Protocol': protocol,
            'Action': action,
            'Target_Attack_Type': target_attack_type
        })
        
    df = pd.DataFrame(data)
    df.to_csv(output_file, index=False)
    print(f"Successfully generated {num_records} records at {output_file}")

if __name__ == "__main__":
    generate_dataset()
