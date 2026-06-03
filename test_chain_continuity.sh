#!/bin/bash
echo "=== TEST-56: Chain Continuity ==="

# Создаем audit записи
python3 -c "
from pathlib import Path
from micropki.audit import AuditLogger
audit = AuditLogger(Path('./pki/audit'))
audit.audit('test1', 'success', 'Entry A', {})
audit.audit('test2', 'success', 'Entry B', {})
audit.audit('test3', 'success', 'Entry C', {})
print('Created entries A, B, C')
"

# Проверяем целостность
echo "Before deletion:"
micropki audit verify --out-dir ./pki

# Удаляем среднюю запись (симуляция)
sed -i '2d' pki/audit/audit.log
echo "Deleted entry B"

# Проверяем снова - должно обнаружить нарушение
micropki audit verify --out-dir ./pki
