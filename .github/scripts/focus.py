from pathlib import Path
driver = Path(".work/xsh-forge-qualification/run-sealed.sh")
driver.write_text(driver.read_text().replace("xsh_rust.py","xsh_control.py"))
