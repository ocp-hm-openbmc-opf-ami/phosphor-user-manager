deps = [
  dependency('systemd'),
  dependency('sdbusplus'),
  dependency('phosphor-logging'),
]
systemd = dependency('systemd')
install_data(
    ['phosphor-kerberos-config.service'],
    install_dir: systemd.get_variable('systemdsystemunitdir')
  )

executable(
  'phosphor-kerberos-config',
  'kerberos_config.cpp',
  dependencies: deps,
  install: true,
)
