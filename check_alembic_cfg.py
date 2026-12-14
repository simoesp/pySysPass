from alembic.config import Config

cfg = Config("alembic.ini")
print("script_location:", cfg.get_section_option("alembic", "script_location"))
print("config_file_name:", cfg.config_file_name)