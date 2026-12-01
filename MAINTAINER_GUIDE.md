# Guía de mantenimiento de SentinelLog

## Instalar y probar

SentinelLog corre localmente en Linux con Python 3.11 o posterior. La auditoría está pensada para Ubuntu 22.04 y 24.04. Necesitás Git, Python con soporte para `venv` y acceso a PyPI para instalar las dependencias.

```bash
git clone https://github.com/g0xlden/sentinellog.git
cd sentinellog
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
sentinel --help
sentinel logs --file samples/auth.log
```

El ejemplo sintético devuelve código 2 porque contiene un caso crítico a propósito. Para una auditoría elevada, seguí la sección [Audit the host](README.md#audit-the-host) del README. No ejecutes con `sudo` una instalación que pueda modificar tu usuario.

## Correr los controles antes de abrir un PR

```bash
ruff check .
pytest --cov=sentinellog.parsers --cov-report=term-missing --cov-fail-under=80
sh samples/build_demo.sh
```

Abrí `site/index.html` para revisar la demo. Para probar también el empaquetado, instalá `build` con `python -m pip install build` y ejecutá `python -m build`. Deberías ver un archivo `.whl` y un `.tar.gz` en `dist/`. Los workflows de GitHub Actions verifican los tests, el build, los secretos en el historial y el código Python. En la pestaña **Actions**, abrí el job fallido y leé el primer error antes de volver a ejecutarlo.

## Actualizar dependencias

1. Revisá los PR de Dependabot de Python y GitHub Actions una vez por semana. Confirmá qué cambia en las notas de la versión y esperá a que los checks queden en verde antes de hacer merge.
2. Si actualizás una librería a mano, cambiá su rango en `pyproject.toml` solo si hace falta. En un entorno virtual limpio, instalá de nuevo con `python -m pip install -e '.[dev]'` y corré los controles de arriba.
3. El binario de Gitleaks tiene versión y SHA-256 fijados en `.github/workflows/ci.yml`. Al actualizarlo, verificá el checksum del archivo `linux_x64` contra el publicado en el release oficial y cambiá ambos valores en el mismo PR.

La configuración de Dependabot abre PR de actualización, pero no habilita alertas por sí sola. Un administrador debe revisarlas en **Settings → Advanced Security** del repositorio (ver [cómo configurar las alertas](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/configure-dependabot-alerts#enabling-or-disabling-dependabot-alerts-for-a-repository)). Para CodeQL, este repo usa un workflow: si GitHub indica que ya está habilitada la configuración predeterminada, desactivala antes de usar la configuración avanzada del repo.

## Mantenerlo con poco tiempo

- **Cada semana:** revisá los PR de dependencias, las alertas de seguridad y los checks de `main`. Si Gitleaks detecta un secreto real, revocalo o rotalo primero; borrarlo del último commit no lo quita del historial. No pegues valores sensibles en un issue ni en un PR.
- **Al cambiar reglas o detectores:** usá solo logs sintéticos en los tests y en la demo pública. Leé [la guía de arquitectura](APRENDIZAJE_Y_ARQUITECTURA.md) para ver cómo ajustar los umbrales. No subas reportes con logs o datos reales.
- **Al desplegar:** verificá que [la demo pública](https://g0xlden.github.io/sentinellog/) cargue y que el workflow **GitHub Pages Demo** en `main` esté en verde. Si no se publicó, revisá **Settings → Pages**: el origen debe ser **GitHub Actions**. El sitio estático público no requiere un servidor pago.

## Por qué no hay Dockerfile

En un contenedor común, la auditoría observaría el sistema del contenedor, no el host. Darle privilegios extra o montar partes sensibles del host ampliaría el acceso sin aportar valor a la demo. Instalá la CLI en el Linux que querés auditar; para publicar el ejemplo, GitHub Pages solo necesita el HTML estático.
