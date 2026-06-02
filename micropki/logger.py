import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional


class SensitiveDataFilter(logging.Filter):
    """Фильтр для удаления чувствительных данных из логов"""
    
    def filter(self, record):
        # Маскируем потенциальные пароли в сообщениях
        if hasattr(record, 'msg'):
            msg = str(record.msg)
            # Заменяем возможные пароли на [REDACTED]
            import re
            msg = re.sub(r'(passphrase|password|key)\s*[=:]\s*\S+', r'\1=[REDACTED]', msg, flags=re.IGNORECASE)
            record.msg = msg
        return True


def setup_logger(log_file: Optional[str] = None) -> logging.Logger:
    """
    Настройка логгера с выводом в файл или stderr
    
    Args:
        log_file: Путь к файлу лога (опционально)
    
    Returns:
        Настроенный логгер
    """
    logger = logging.getLogger('micropki')
    logger.setLevel(logging.INFO)
    
    # Создаем форматтер для логов
    formatter = logging.Formatter(
        '%(asctime)s.%(msecs)03d | %(levelname)-8s | %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    # Добавляем фильтр для скрытия чувствительных данных
    sensitive_filter = SensitiveDataFilter()
    logger.addFilter(sensitive_filter)
    
    # Настраиваем вывод
    if log_file:
        # Создаем директорию для логов, если её нет
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Вывод в файл
        file_handler = logging.FileHandler(log_file, encoding='utf-8')
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    else:
        # Вывод в stderr
        console_handler = logging.StreamHandler(sys.stderr)
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
    
    return logger