import os
import requests

def download_file(url: str, dest_path: str):
    print(f"Downloading {url}...")
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    try:
        response = requests.get(url, stream=True, timeout=30)
        response.raise_for_status()
        with open(dest_path, 'wb') as f:
            for chunk in response.iter_content(chunk_size=8192):
                if chunk:
                    f.write(chunk)
        print(f"Successfully downloaded and saved to: {dest_path}")
        return True
    except Exception as e:
        print(f"Error downloading file: {e}")
        return False

def main():
    # 1. Download CICIDS2017 Sample Dataset (approx. 10MB)
    cicids_url = "https://raw.githubusercontent.com/Western-OC2-Lab/Intrusion-Detection-System-Using-Machine-Learning/main/data/CICIDS2017_sample.csv"
    cicids_dest = os.path.join("data", "cicids2017", "CICIDS2017_sample.csv")
    download_file(cicids_url, cicids_dest)

if __name__ == "__main__":
    main()
