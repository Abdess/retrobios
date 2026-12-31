MAME_VERSION = mame0288

$(eval $(call register,mame.emulator.yml))
$(eval $(emulator-info-package))
$(eval $(generic-package))
