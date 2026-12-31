RETROARCH_VERSION = v1.22.2

$(eval $(call register,libretro.emulator.yml))
$(eval $(emulator-info-package))
$(eval $(generic-package))
