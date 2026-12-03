"""fwaudit.py - offline firewall change audit, one file.

Python 3.8+ standard library only. No internet, no AI, no extra
packages. Input files are opened read-only and never changed.
Results are written to NEW files in the output folder.

  python fwaudit.py           open the window
  python fwaudit.py selftest  built-in check, must say PASSED
  python fwaudit.py run --algosec DIR --rfc DIR --out DIR
                        [--smax FILE] [--date DD-MM-YYYY]
                        [--operator USER] [--config FILE]

Add the file-name part of each firewall to CONFIG["tabs"] below.
"""

import argparse
import calendar
import collections
import csv
import datetime
import glob
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import posixpath
import re
import sys
import tempfile
import traceback
import sqlite3
import concurrent.futures
import gc
import zipfile
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as _xesc

VERSION = "2.7.0-single"

DXC_LOGO_B64 = "iVBORw0KGgoAAAANSUhEUgAAAJQAAAAYCAIAAACTLEMgAAAN4klEQVR42t2aW6xeR3XHf2vN7L2/71x8y9UmcRLn4ti1cYKpoCEplwRCEy6V2gIVLxSEKt6K+lBVfa6ExEtRpdKq6UVFvQKFSCQlAXMLQWmaqAR8x07A2HGCE9/O7dt7z6zVh73POY5zbB8T5EoZbX2a/e09e2bWf9blv2bkE39zkuWVSC6trryuvK6srnzU1Rf/9Lr0OnoO5OApkgM5eq7GhuOXr155/Q0TGzcXl10B4Ibo2R2YocqRn9gDf6rDcSZXsuYq1t3EtbeybiPlAMAdfIm2r72c+WU3ThzihT0cO8DUMZs9rtS+5Xdl871YRsOr2s5P5+QL7H+Cg89w/DBTp8iOOeY45pIlZIkZzcQkIROyBJOY6Ovzf8b+lpAlZGKWkAmtxEaqWge1lCMZNFLGZc6s8FR5XdnoDPC6a/GfwttAjp4COXgOpB7I2YbDJ+eePzj33zvGN24Zf9u748rVS+MHIFoIeZbpEaOXeHE3T32VNVf7hjfJrXdxxfUguAOI/KpwwzvYhOljHHqSQ09x/BBlwJ3sNJnx8pzduSHq08flqQfZ+zhpRDLa7D7fQrqVIV1XiMzfzK8ZwQVHFp464oiLgLj0dUNNgqH9JSEizkIXS8oSL62pfDTwuqQeeD3wuqIpva5YxC+SguTgWUmRHCRHz4E2kNVyttS4F6Ryz5Mz+58e3vvhctOblsZPICpoPyADFWZfkgPfYvejXL+NrfexbnMvNeS1QtiNQYSTP2fvo/z8KSpoEu5W584gaIgIZwj8Vc0P/o889g+kWUaNZfCs4LLQSDrUHHEwwcGkR8XmsenqhrhoB5WjJuoijrooEk2CSTCNJtFEY4jDs0THGSgGcmV1JTZwr8wrt4FYZbnyNJC2srbSpvIU8OBE94AH94gHt+gWILh7TlgOpOB5am5uTEy++le5+VjYdudS+DlVxAwcVYIiGE5rKsKxPezYzXXb2fpBVl9zTgu8TDspgiij0+x9mAPfphRSS8LcUFHHHHGcJMVQPC+N3L7H+N4DtNlSp1imBCxrDH377AgBDQSXmOnMY+wMY5SYJARilhC6p4QkMXSmVUKSqASkSFKpDlQqkYFKJTqIa4Z1NxIVQMxdRQBzD3hpdeVtSV15U3pTWFN6W3qqyEX2Co8eopdKUFL0qJYihZLULYgpSVKr0/XqipysaVO01iRls/C1z/twKLds713dQilKJi4j1bSzDJSoZCMbKibQGsH1F8/wjZ3c+h4230esLh4/x7zv9NnH2PMgPkNK1qKAOK6qQhXVndnWqnEpJryakFcjd+gZvv8A2S2buDuqMSBiDTq2BhTLGJbxEAxNREN7z6fR0NbFNWZics2oh2gW0GAoEh0VVCUGLdSrEKpIUUqJlBIKyebnmqIsTHWp6c8bgwWD4q/S2z4MyVOn2mf3tE9+c/LU0el6LloK4oVmxib41F8wNtnZ+kWFsERqmDvN8cP+wl4/slPrYwS1Oqkq4oaoOuMVgyvY9iHWbgWwjOrSxm3p4OIwO7/EyX3UieR4B5vQLUUZ46pf48rNrL6WwQqKISGeIRJHYDRtX/4znT1FY25ZXCmUyXW+7T2yfgvjq9HARRj1RYH68l4Wd+eSFE9t2vHvxdOPpLYN3oooEwWb7+a3PnEB1cmJozt97zfk5X2o2MjAVMRUtAzgXHcHmz/A+GUXcIQLKp4aDu5g/9eRxGyLGNbF00qhDNZy89284XbK8fOvAH/iX+TADptqJWd30ULZ9G7u/AihuDQiFTO/CGuzzPXzai3tHYz4Q38rP/4mTUbEomo14A8/x/iqMxR3fl37fBy4EJof3cWehzh5kDaR8S4cA8YrGHLLvWz4TYrhonzPHFT3qhtHn2Hfw7QvMz3CHc8geGasRFdy6/tY/xZC7F/uolCRVwyvK3Mn+Y8/sdEcyXC0DH7z2+WdHwfH7DWSmWVCcuk0rydSOdnnP60zL5kbEnQ8+js+LlvftTR/OrPhAgDPPsbuB8nTzDXzi0UJwrBEV3DTO1l7OxNXnP2Reppje/jp48weIWXqhBtmiFMprXHzPWy8r8f+/Ba4G+q+7/DkF5hNlrOq2NiV+tHPoOFXEAAvu0QuWRHBjFjqW+/n+/+srRGEoHJ4N1vfdb4Ji8x7VUOUDXexdiu7vsqhHyBCkxEwYWQUUzz3dfY/wor1rLqWwQok0MwwdZRTh4mJlBilXrMRCqVUJm9gy++wav2i1T3XMlocD35krzjW0bSg+sb3EIp51HndgQeI4s6GN9q3vyBiTlDcTj6vy2TcC+mP4Sre/DHesJ1dXya/zEyLgSimzDkKo6Mcfwm0s9Ukw1rmDMuLAcFkRYpsvJ8b7lrUtmWZOwHkxBHaRHbNRnbWb5ln+rxewQOE8TUMxyTPiiigaa43RIs5ieVBuHYrV23mZ4+z5yGaORykk36gFZIjGTppGu7zXtBBKCLr7uLGu6km+nzN+bXtLHboRj1Dcu2zCkPGV8+7xktXLulKWYBQRRAxHAV9DU6il7v2dLu/5s3sgrE1I8/j50DGnbbt4RRBLr5fE9wtGeZmly5y+P/TvC6AnDpu7Zyoa5dAqcZ7c7pMCPuElnL0R+z+Cn6auu2zaJ2RVKgCRei7Q0nOyDDrSaRn2oYXvsehx9n0fm58JyLLpYmdemmgHMPp887tjMwcpxoCyOsWPEMDh3fpWLQ2u4oWwVeveyXHP29zBFFmT7D7Kxx9CpS2Q11BiEoVaYThOlau6wOWeopTR2h+SqzJxlzCDTdOzaHO3i9x5Gm2/h5rru89X6+7F7KcK67m+CH1jIsWwnM/5rJrsIyE1yN43ZxTyw8fIWfFe3u17tZFbnc+qtDFO8bB77Lna8gsdeqxJFDAIBJWcf3bWLuN4eqzP9JM8+Junn2MfJAMTbdZg0012h7g25/hpnvYfB/F2IWpgjuCX7NZDj6BebfvY088pLfdQwgXYUJ+RST9l2TfF6lzCsKOv+cn36ExU9eolEM+8lnGVi5BUpcg6T9mz0PM/Iw6YT3rx5XJATLOTfdw3R3E6nwkHXj+f9n1IKMXmW3MRDBxAWOsIqzwW++XG9+GnkXSlxLAzEke+CM6km5QBt9yt9z/yc6zuqi8Bva9TGFfQpKeW77/b+x6lOyOeQg6UfpN75I7Pnqh9FjD0Z3s/yYnD6DKKIMjIEIVcFh/B5ve32vbedJjbn0sk1v2P8rehyHZbEIMExCNQlSGa/2md8h1b2YweQG/+8jfsetbzLbkbIgWZd7+3nD37xMvVXosm8sylsWZKWdZ/jJysMz0CQ7t5JlHOX2E1lzMVbQsbLhCP/TnDCZfwZDcyQ25ZTTF6cO8uM9e2KnNCRSbbVW7JLYiznhFdSVbP8RVmxcjT1l2YvrU8/zoixzbTZMtzROJzoGJwpCrN3P1Ji6/nrGVfWJ6wQZ0Rn52ir/+NDOnzcgekoZhNZhZeU18yz3xhk1hctUZWruEFP0c23BLZquXfvaX/7S79LaiO82QSpoij0qawlvtNupoFYueAh49KxYsBbFgScUiSbFouXtHuqekIJ1yKJJt9qSWgjsZ1AmBqBRw7x+zftuiNLvKiZ/z3c/R1jaa1rGCoDTJkuliROqMF1hg43u55b2E4qK3hDrO0CHx3A/sh/+pNsVsYy4kU7DsKk4RMWe2sTim4+Pc9ttsecdiGq9Lc+9/2r/42ZxjbZjEFGIZyhCLE0l9Yo3FmFyNmDWaaGvBNCTUJSaCa0iuSYvaq0aKRqtWqpGWjZaNl40WjQwaKRsp8/wSUOn37LrfODdr2Vq8wRvxWmwUvHYfmSfx5GRI6lk8iycha3/KoT/iEBduycFTIItnPCHWx+4qittINIgJqKo6Ae765CuQWyipoTlFyirYXFbJJjZ/lMBlGGmNK29n8wdYsfaX3IwVQeYjixvu0LVb2fWw7dmh0WiTmZCzudM4ydRc6ilofG76FVqkihu3bLf7PiX/9Y9qOnI1CyMkZ1xEZ2eM6LJ4JiVLnD+9krr92EarkVArI0KtsZZYSznSqpaqlsFIBo1WGT0X+Y+0M3ht3rjXZiP32rxO3uDZSebZyOY9MNnbSM6eAyl5juTk3XGVefwsBSx4DuKEbodXEFGVfvtzGIljvP3j3Pjr5zgGIbSZzg3R70VLqVRR5lou38rGe7ni5jPC+l82z7CwzzCYZPuH9ca72PmI/eQHGjI4o4SZmZuZSqDOSyQ0RHELt7+9HUzY1/91Mufjo5SISTRLyCaZYBJaJIskNItkJIuYSIs2EmuKWoray1pi7VprGInWrrXoSLUVd6vPRxXETc3Uk3hSz2JZyNIxITfF1E0w7euIu+DqKH194Rdc+tM0nXUSOp1RIapGIQ645U7e/EEm1lxAY8Q1KEFRoXYbXqnX3sZ1b2X1+t5B+LITWhdOtjnurFrHnX+g297HgSc58KQ9f0BVFDChbpBClozsRHErNm2XdRtGjz/ie3eW5pgmI5kk0ewhiWaPWWL2/gBES1FLVUvVUNVSjaRqelWrGqlGUtUySMReeucBTzs31sGzgFaHBx0eXaXnW7K4b+6vdKzS+9eFTXYHEQMdm+TyN7DhNjb+BquuvoCt6xh3HNjYCp24kss3cPVGXXMDsVzkfGcHAq85XyfSf3nyCm6/n9vv11/8lMN7OLyfl45w+gTN9DlTiaK4xZWrJ+77SPWWYzP7dtbPPZtfPt7O1j1aMn+Oj5AlNlLW/Qm+avHqTWWHYmUd07/QHP8PvEww31vjpZIAAAAASUVORK5CYII="
DXC_LOGIN_LOGO_B64 = "iVBORw0KGgoAAAANSUhEUgAAAOYAAAAlCAIAAADZdAL2AAAZiUlEQVR42u2da7Bd5Xnff8/zrrXPFd1lXZGEJEACiYtNsPEFG4gxuHYKceykmTZNnXb6oem0nbaup5O2GX9ox502mfaDO54m48nkSxzbsRPbgO2BYHBcY2IMSCAJhISQ0AV017ntvdb7PP3wvmvvfY4kdCQEljLs2XNm7bXXXnvt9f7f//s8/+dy5He+fJwLfQg4KFZ4XXhVeF16VXpdkLcLr0uqwqvC6pKZbxXU6jFgiolbwAImWHAL4uXwwOCcK4YWLR698srR1WuLufMA3N1dVGd1fe6IcHA3X/4cZcHQFYyMMmcRi1awdA3L1jNvCaFoDjYQRLgUH44ZqtBc3uQxjuzhyG5OHbKTrzN5jE5bQ9vXf0ze/WnckNnfIvJpTx5mzxZ/5Xk5vJcTh21yTGPEHQMHdzy9EpPgqIlGxAmGmqihhkZRRy2/q45GCYZ0DzDU0h5C3ikaUcsHa3d/JUUlrShFRVlL0ZGilrKmKM6IwtncQwSH4LEgQbAqvS4ayGZQJnRSlaS3qiJv1IFa3QKmbkrz7G5blPHKJ8fqwwePPvfUEQ0jV62Zd+Otg+s3iEgzfrN+qGA1k8fonODkAfZv5WmDwJIrWXEt697D8msoB/MQ4rMd77cDq831aAA4tof9Wzi4jSMvE6coFBGtjWhmTquU85pyXWTv3epbHpGXn6EzKSrURm1q7jR4dppt700bEDCmf6OLC96gyLsHOpkO8hWK90EJBMRFQNL5DHHUEUNMxBBQUBctTofirLArgBceS89w7CIys2kD4rzTq0zD1IVVSlSm4VXcQtrppphgmNcevXKR2BIvdu8Y2/Xc5Io1Ix++t7VijbtLlx7OsRYIKogj4E50DBNXjRzfx/gBtj1iIwv02tu45v0sXNU3RPILZlZPk0fojLHnp+z+CUd2MlhiToxEt2i4I45xntMs4UQ59BJP/gUvPy1FoF1Z7ZpwaDMhIP34kC5tCeBIwqgjfZiWvg3yD0G99754Bq70XVY6lST29Qxc9UzSYvRBdgZG/RwmgRdetxIQ6eNX7xRet6iDV2WPcRuK9bqgDpgQE6eGHsXGfpYNboIFy9SL2bhVwW3OvhdPfOX50ds/NnT7J6bxxBs/gjSLviPmQRRBxSxqBZhOHmXb92zLQ3rVzVz/UZZfh/ziTAV33NCAiJ96TXb+NXt+ApNEc3OfqEFwV5DEcQ7KjLE/t70EPPkX9uS3NIhVThXVEG3MAHH303HhgiQa9N5ez1fQw2vfTRNx3FF3XNx7SJXpGE0b4oi7uoiLZuAmos1cq9Mg62cxVc+wzLql5b7lDTSpC8t7Cq8L72RLgLq0qmstBKK6qVsgSoJmzySI/RZCD8reoNlM8Ym2FWIDTzw0tX/XwKf+uZQDs0KtNkuPgoiouICICuCuOE7HVIwDz7D3575ik9zwCZZt+AXYuOnnSKB9yrc/6Dsfk6KmU1udQYGYuOThbyy08z5/1ebhL3HgWepoNSIu7p7YOp+xYczpiHBwoQ+O/bB1R8nI66Ew2wBCQ5k0PIrlc2arwJtp0bV6XdQkUWzo2riFiIsI3UnV5XTpm2giPWfL65JqACu8DlIVVC2q4LGUqqQu6QSqFjF4p5BqwK2QGKgKicFN8CAe3BRXXEHN87aQIFuk3y0uZhniRJUM34BhdmqqnvvK1vZX/1fr1/+VlAM92jibYRBKxPJNVqxZb10l/1QBMROhY6omR7bzg21c8342/Qqji8+Dzt8kuQqIEitefJidD4udkrqiA5Jx4smc7OMSTwTnqiEgcq6L9IzX7/0hh19gstaevZzGXQATcFUVcDNHSJMaw8FFjOCqeclGLQNOXcRQQUVCZn1RR4TCBKEQVCT5FiqighqKKAREuzaAE0QKpHApLL8reSajRWt43uz1gWS8tqgKq0oPJaH09KxKpHAtXUrTkqp0SpfSq9ItUAYPSkzc2QDR1GNAuvZAQPKGizhuXtd1RVTzYKYSQ9eEMB+bZPTV5+s/+x/Fb34OLd6IbaxmwCkC5mmA1IwQGvbFpVnNFMRcxDum4rz6BK/8zDfeI9fdSyin23EX+2ExO1gHt7L1m0y8SjszazKsRXpLoScj0kXFpFCCoIrDaItq6hzGsZs/9Idy9AWbrMRMxPtXUhNRTEUp8sKilsDqSTRQF5VQkNFDA7hGQEhEGGI2PbsbapK2Q0RcQnQ1CV2twCR0N2oJFa1KyiBlIWWQspJSpFQpVUqhlK//ZPI0JeBsq2t2kkIGXwzNgh6IgVrdFROvCzx4VGLmRVxxcRNc0nZ6ztjjUSDtp+rYySPxwN7WxLHBIONTUyIePH+v4upRVFoD4pvvkI//0zOzYGLf8WP87AGqSW+P+9gRPXXYpk7qSIlDHRE1R9QS3SIiIq7uLiqKOoMFc1b5pvtl2fVvCd12l4iJo2z9Jq8+AdCx7ALinsix6+244sZAQaG0a5MBHZrP6CIGr2BwhHddz/LNZx5GN0T9x38qLz3KeOUx4i4m7pbOT4TBgk5keD4Lr2TeEkILs+zv42nu5GdjkhqNkySkdd/Q7rvJ5fdpe7Tvs6e/lCSBRQoTrSU4eSZ0/8p0i+ASUyOrTvXKzurpv7FtT7bU2nUMXmcmFlOLqkoJn/k86989W+WrmvKj++TwHn/1WXltJzIFThUNFXEEQV1MUM/3RnVQMWftB9l0P0Nzp2mZF0cTcHY9zvPfgknGOiboNA9DHBcBFwqhFWy8o/OvYtXNLLiKeSsYnDer70LYt4Xv/09qtzqKe6O5uptqAbWx4YO+8UNy5UZCecmiQmL0WbLs7LSE/rXzwieDiHhjQwPVzi3Vg38yPH5kslMVVotbkCg4ql6ozF/G73yR1sCZlankgIucwYsaP8a+Z3jxR5zcRRFsskI1WwrdJVNwUBWGSnSUzb/KVR9403TbBSuc2MvWr3NsJ+2K6D1ffJp8I5RCGQjzWX0rK25h/pVnWvQd0TPfAYEY+cbvMXbQ2iZuuGOe/alWYGgRd/wTVm+eecLzCCu96VE/XUY94xuXMsv2HANRGzth3/pSsfe5ut0piCT7TiEUDAZu/y1uuadnEZ5DQmr0+e7o7t/Ccw9xZAdBrB0RF++iViQJ4TS4WbCBTfezYA2AWTInLgSsnTFe+AG7H0WMdo0ZYjnOlI+UrNC1CgYWsv6XWX0bxcCMOzNLlcBfeFx+8hWbqBu8gru4UAbedQ33/EtG5uLWuGFy6bLsJQ3Z6d6JT03YH//HcOxVast4FQhKWdjcpfrZ/04I5x0C6NewDj7n2x+Soy9QRWpPoZyeFg4GKspQoHLW38HVdzOysDkJmchnA9ZYse9vefH7xBNMtHHwmO1FuqgVcIZbMMKGe1nzforBfCvOSKVvKER4rP2b/0VP7be2icckvoo7ITB3Gb/2+wwMz2rCvwPZ8/apX93Jn/wnvMZw9eQtEaAIfOY/s3LjecdyezzUAG73/2PrX2LHfbzjqIhJX8QxOQoqznALH+Cq21n7YYYXzlwW+kXtfijHDnv/ll0/pDpCVVMZYpj3LcQp8gSDShTW3sE1H2NobnMH9Lxt6GTAHNzOg1+0qpbYJAqk7BAp5NNfkMWr3w4V7yI9Ci6XhwYssmI9N93J849QGW4oLkgoaAXf9TNZufECTak0Wgm4V93GihvY/l3Z8bAEt7Y73qW1Bn3KRCRMsu9Rdv+I5Tey4j0sXEc51AcpmUZ1J1/l0HPse4p4nDrSqRshQKZJ9R4onUKYu47Nv8b8NT2wXhgFJkP25acolEoh5jukSkvl2rtl8erLhV8vN8hmYDnv+3ts/SGYSA4EpDi77H8R9zd167vAbY1ww2dYcQs//6pO7mGyNsuxnga5ggiegGsceZZDT6MjzFvNvCsZnk85hARih6kTjB3i2F7GX2OkRaeiitMEhxnB++ECBrn2k6y9vceRb+ZHacCd13YRDfMkTrsjZnREbrjr0koD+jsHWQFYsNxXrJdDL1CbiychV6Nx4iDtcQZHzxEMm+XEcGfhWu78HLseZetfalEx0QHNaEvWZIqhmTIZAcpJTr3E1B6iEw0k2dmYU9UgjFe9YECaaT2ZRmgFYmTxu7nu7zO84Dy8q3M+OuOcOEAnYgZgrggtZcE65i1968Ij70C25y3Jyms5utMc8YiIpthPdYqpMQZHL47CknJoNLD+LpbewPZvs+8JQqAdQbJN2Q9cESrBnXaVjWlxotOpeqGY5FpN03Ecd1pKqRQL2XQfSzZdzIBFmhtTY0ycdDMhzxNDVJWVG9+S4Mg7kJ05BqrMX5KSWnL8W1xQVJg6BUsvIqtnTXd0Mbd8luXvYcdD2D7qlCOqiDYbklMcu7yYcdyV1U4XGZuXITA4j1W3sfYjFAONgnGxMOQgTJ5AxE0kqVqeYcucxT1j9x3IvrW4LQckRQ9VXBAREzTlcXfH6WKZIhJwA2f5jSy9nie+zNEXqWJGauJXaVArXfbVRjOw5pIaPZgmYcqcIBQD3PyPWLgOwCPyFrhBZt3EKnfDUHGieWjJZTj6lyVkpe4Q1ELKJcQFVGaRx3RBpN71TvY/zY6HOLkf8yZ80MVrn5IlTAsdJbhbkzPQVbKynuVUkZ/+X666nXV3Ug5e7FzHJG8UyfFyTJopoyJSt3kHsm+TB3b8UEKJe9YNVBwzhudwEb2J7ho99hrb/opDzyBCjL2J0UvJFNzRhFoFhxpL88mymBWtm0uVIeuOp+KqE+x+kL1PcP39LL/p4tuXg1dYbYLTFDFomkXHD71ZV/UdyM5Sh7J92zXxVjIMghA0DswJg1f0YP0mTcAUqbLIzofZ9l1Kp1MjoafPepdQQRR3glAqRaCKREEdhbLEjKomxhxBc+sjWsedKtKpaR3giS+x5D3c+ClGFl3MXMfBUQZHZWoMDJccrRX3V3bIOSJ270D2Ivi/cOI1PbwrR4wSQDVQhjBvKa2Ri0OuyTY9/CJbvsbkfuqKTvK0ukGyLp6EIAwGOpEwwtxVzFnO8ALKQVDqKSZPMv4aR3fRPsCQ0o5YbEi3y7UG0AGHwz/n4W1s/CTr78wk/WboNk2wgRGds5Rql1WuFnM0uO2yfydHD7Bg6SVQ6PZ3FrKGBH/6+1Ji7ZzWjGCgQXjXOkTeVCCnawlMnWLHd9n116jQTsUC1iSE52TAnOQwEKDF4htYdjML1rxRzt7xvRx6jj1PwOu4U0ekAWufe+/jtYYxtv45rzzpN35aFq2DCw3VZt8rooFl13BklyZvMFXNIKjxxHe495+9VW7fW7TQXjY5BolvXnuZP/s9sKYYRkTEFG0VfPzzLNtwIbSUfayUX+6+6zF5/tvIOBNVU4KnQJ8WqwgMtdARVn+QVe9lcO60U81QXumLCMQO+5/hhe8xvo9odBpvrBtZcBDMRAcDUVh3Oxs+zvD8CwduuiH7tvnXviC1pYQYN8tzUEt+6wssX38ZxWwvp0wu2hP8+e9zYr9F00YocBEdKJi7jPu/QCjOb42b0bXg4FZ2fJfju6kjVbfSrhvxahz54QFqYc0HufpuBuc09Hw+mVxu/soTsu07VEeZ7JBKA/J4NId6UIyREhtm40dZfwflUL4V55/JRYx85T9w8iCdiEU3lyxyB+Yv47P/jcF3MrkuosaUWGr8hD/wv+X1F+gY6ikNG8VRHS54/2e55kOzo9jTsqHd2P8MOx/hyA5UmDLUpuVjSVMalryrBRu5/j7mruizJS5oklST7Pge2x6gFCajuWk3u9sRlzQPNMBAYeUCufojctUHGBjtM2Ma/+yNLyBh8WcP8fifMlnnZANvfmFZ+qpN3Pe7MnqZ5MvGaGcX9LhYOeYzOorMym/oJ609W3jkj5k4Yp2omVwdEVfVltroEv3Mf0XDWasSegWk098de52DW3jpx4y/gohNVmjKMJh+YGLZkRY6h+vuY/X73qwO1Q/c4/vY8jVe304dqT13cKJXRigQTULKLtc5rL6VNe9l4erT5mFjVZytKqHq8Eef48Qhqogb5u5iolGKVqusRhfrx387rNvcfMJnVl1f6LD7BQDkMmbZuvK92+T5x9j+NxRCxNUh6eCYiJYFwbnn37Ny82yDXp1xThzwo7vlwFYO76SIRKNTQ2o7IdK0CBARcxRlUKmd9R/muvtpDWd+uohSGrD7xzz7dWzcxjuAJhfPmxrBlKJYiwZoFYx3bMFqXbmZd13NolWMLJitRbvzKb7+RSqnrpEQm6YstRStEDqmet0vFTfdXqxaL2Xr0mXZH/z4YNPLLQY39TrgSlSPgajugagetVco2y2RNWn2pELZ5oCYEpyaMloHC6Tbnj+rbtOKbLutJJLcqUrs+PGD8vpeJo9RKu1ISNSbnHVxRTQwUrL+Tj7wD9+wwvYozz2AVbTHbPwo44e1M8bIANGoajPNQoD0WlA5yZ0mL8ojK/WGT7P42osv8tNXYTt+lK1/xa7HCWJt09R6DDzZHua4u4GreqQMBKUTocXgHB9dxPA8GRhk5WbW3XKWu2GI8uAf8ezDsR3dMHpl2VGDu4wMDE4anaG5unxNmLPQyxIJqZWGSdNrCKaXxTZ7moYuQOoeF+lWfgfrVY2HOK1oNpWDBxM1Cd5POz69+0sTtCme3j5VULWaplrdjdKrkrxReB0yiHvtW/orwnstiTymjlpClF6zgqYBTIZ+zBEgDI95I7cOQTQVmEq3pA6jyUByaZJkXUQGCxZcw23/oKkpOMtj6iR7fkgIWFSDaLjYRJXD7moz7hKOp24WIy1ii42f0PV35YxEuPgx4a49PbKA9/42a97H09/QsT1M1eapPAvcxHI/F7zGxGINikWlpjMlp17DneFBTFl3y1m/yJ27/7EfPhj2vzDVMTNy00IP5mqEYx03l9Inwp4XRXfTa02QGhj2tSbo61pgaOx2KnCNUtRSVFLWUlbdJ81fLWspO+mlSC2he4ydZkWcsV9R0Zk87tZxavPKqNzr2ivzWHl7AKutqqjU69RuqCCquzQNCroNiApc3EKmz6rp7ELuqEUdcHVXmpLuBGuzQk0snc0JOd/fRDTlDKSEZDEBSatlgpWKDpUsuoZ7/g0azmESaLBKtV0ZKdfK8nzIt0TAPZcmiqbi66HCKpOVH2DDvblI5q3O0Otmly/ZwEc/z4uP2pbvaDme9IQYXVOBjedEBXHH6jSeZrW6oIGJinLgjexFN0Ipv/7vqq/+weCBl061LZqANP00xdCoUjnWdg8xsYtTGImEzLAo6oSIOhZFjZiacpqEKBIpokhHvBJq8RqvxSvxGq/EarFarEMdJUaJU1LVFFFalRbedO/rWmXJpOa0l4VYxE084lEw9yhubrViTvrGWjwRp7mbJ7Rlmsx86W5ghqUjm8Qlc6I3nQzFo+Bg4hFMcn84zx9xwxRxLOGGphcGqQVVagNpKOo6VLBsE7/8u8yqJ5fjdcpV9WnOSs89cBBRxRgqmKpYfJNuuJuFa7Mghcjbk1EqmhvIXXuXrr6V7Q+z7WHiRGi71ahhlrwi78LXHTHHLcVgc0ecs85exY3WYPEb/7b9jf9zxd4dRyfrSHCR1MQl86WrIWbJ0pXuImguJhK910Az72k6vUUPHSlrQk1RUdaUFUVNmRrEVpS15z01ZUeK2suOlEZwk5lOmE9rjNfX044iLdbN00O3B5Zb8LTcO9IzWCW5BZLXLMm2n8u0Ho1ZQ2kO6BU6i09vUOqNQDjNQ+/G75OUb46qBnPTwUB0bvgVbv3V2ZKfZyWq3yqSpsOYOahpESgDFSy6iY0fbVIBrbFU3k7nQrOeMHgFN93H1R/xbQ/79sdVjmOuU24uGJiJd1PDwBy1BKvZzAopBwZ+41+3H/s2P3pwKJSnKq89tYLUvpZEedHP7Nt0zIy9/d0uRmKEbAzQNQmKWlqVFBVFrd39RUUrHZleRsJZBu2sykKR2C49JdOhq5u455e4uk/Dpbi4iac9TUVU7pOTvVzpy9AkNzuZcT0yXeHIYdAcghLEU2tCyXrXgGrtrNzML93P0vW9pmuzMhcdR1UNwzUtMapCK2ihVLUNLJDVt8ra25izvDepf1G5+t00BjNG5sktn5LN9/DyUzz/Q/a/oCUYtN2jO44pHj05QTo7SUk0rbEDt39S1m6aeOyBgX0vD6iOdWKtYl6YkLzdSLCmD2Hsde7uNdrORq2EZKrWUtYSKspay4qilrKirDW34U4YraVVNbA2RM5TRnUoFE8Lt0rXkbfuziYxmaamP8O0WbRzYh1J2sdm9qj1vu653eFoMp0lK4DJlDTpXX/THi8IhWJOa4hVN3LDXay6kDoTTWasuAYlKEBt5qXOvZKFa1l5ky5an9MD8ky4FIR0yWa6OwMjXPshrv0Qx/bz8jO89DSv7ZL6lKgShFpz0kIhs+7vIiJg1lp5Ves3/8Xki8+feuan9vKuwlxD0Y6Yee1SZyNVGwdrOgGLGlrLDESWFZlTp/Nrpt6KspIiSuGnqbazhG+RZCaFhlxNUwOIaWt97hKZoennoPCsRDFtEvVhN7OI9+R9772Zu+oGhka5YgFL13DlRlZvZs6ino1zPnh1xIshMAZGGRrVkUXMWcL8VbJgFXOW9MVMLs3/ldDcn9SfYf5y5i/n5nsZP87hvezfyeF9HH2diWOMT1CPE85HT1V1MxEZuvq6oauvq08cG3951/jeVzj8up08GSc7ZuT/fTDjHx80ElWD0SLRaiVlPQO+XeBKUXtZSVFT1tNTcGRml/pzYPf/Ax+KOE4oIJ6zAAAAAElFTkSuQmCC"


def tool_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    try:
        return os.path.dirname(os.path.abspath(__file__))
    except NameError:
        return os.getcwd()


def default_operator():
    return (
        os.environ.get("USERNAME")
        or os.environ.get("USER")
        or ""
    ).strip()


class AuditError(Exception):
    pass


# === CONFIG ===
# fmt: off
# tabs: name, layout (PA or CP), HA pair?, file-name patterns.
# A pattern is matched against the firewall name in the AlgoSec file
# name (the part before "_-_Changes_Summary"). The first pattern is the
# primary firewall, the second is its HA partner. Add your patterns to
# the tabs that have an empty list [].
CONFIG = {
    "prepared_by": "",
    "risky_ports": [20, 21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 161,
                    162, 383, 389, 445, 593, 1433, 3306, 3389, 5432,
                    "ANY"],
    "tabs": [
        {"name": "DC_Core", "layout": "PA", "ha": True,
         "patterns": ["172_16_188_15", "172.16.188.15",
                      "172_16_188_16", "172.16.188.16"]},
        {"name": "DR_Core", "layout": "PA", "ha": True,
         "patterns": ["172_17_188_15", "172.17.188.15",
                      "172_17_188_16", "172.17.188.16"]},
        {"name": "DC_INT", "layout": "CP", "ha": False,
         "patterns": ["DC_INTNETFW", "DC-INTNETFW",
                      "172_16_188_55", "172.16.188.55"]},
        {"name": "DR_INT", "layout": "CP", "ha": False,
         "patterns": ["DR_INTNETFW", "DR-INTNETFW"]},
        {"name": "DC_EXT", "layout": "CP", "ha": False,
         "patterns": ["DC_EXTNETFW", "DC-EXTNETFW"]},
        {"name": "DR_EXT", "layout": "CP", "ha": False,
         "patterns": ["DR_EXTNETFW", "DR-EXTNETFW"]},
        {"name": "DC_ALK_CORE", "layout": "PA", "ha": False,
         "patterns": ["DC_ALK_CORE", "DC-ALK-CORE", "re:^vsys1$"]},
        {"name": "DR_ALK_CORE", "layout": "PA", "ha": True,
         "patterns": ["172_17_202_68", "172.17.202.68",
                      "172_17_202_69", "172.17.202.69"]},
        {"name": "DC_ALK_INT", "layout": "CP", "ha": False,
         "patterns": ["DC-INTAD", "DC_INTAD", "DC-INTAD_MFW",
                      "DC_INTAD_MFW", "DC-INTAD MFW"]},
        {"name": "DR_ALK_INT", "layout": "CP", "ha": False,
         "patterns": ["DR-INTAD", "DR_INTAD", "DR-INTAD_MFW",
                      "DR_INTAD_MFW", "DR-INTAD MFW"]},
        {"name": "MUM_NDR", "layout": "CP", "ha": False,
         "patterns": ["NDC_CLUSTER", "NDC-CLUSTER",
                      "NDC CLUSTER", "MUM_NDR", "NDC"]},
        {"name": "HYD_NDR", "layout": "PA", "ha": False,
         "patterns": ["172_29_163_141", "172.29.163.141",
                      "HYD_NDR"]},
    ],
    "create_empty_tabs": True,
    "layout_headers": {
        "PA": ["Change Type", "Name", "Change Time", "Changed By",
               "Tag", "Type", "From Zone", "Source", "User",
               "HIP Profile",
               "To Zone", "Destination", "Application", "Service",
               "Action", "Profile", "Options", "Description", "Enable",
               "Log"],
        "CP": ["Change Type", "No.", "Change Time", "Changed By",
               "Name", "Layer Type", "Layer Name", "Status", "Source",
               "Destination", "VPN", "Services & Applications",
               "Action", "Track", "Time", "Install On", "Content",
               "Comments"],
    },
    # role -> header texts that can play that role (first match wins)
    "column_aliases": {
        "change_type": ["Change Type"], "name": ["Name"],
        "time": ["Change Time"], "source": ["Source"],
        "destination": ["Destination"],
        "service": ["Service", "Services & Applications"],
        "action": ["Action"], "enable": ["Enable", "Status"],
        "description": ["Description", "Comments"],
        "from_zone": ["From Zone"], "to_zone": ["To Zone"],
        "number": ["No."],
    },
    # columns added after Service in every tab (the tool fills the
    # first three, Expiry, and the SMAX ones; IT Security stays blank)
    "manual_columns": ["RISKY RULES", "RISKY Ports", "PIR ISSUE",
                       "IT Security", "Expiry", "Title", "RFC Owner",
                       "Asset Owner", "RFC Application"],
    # a partner-firewall row is a mirror of a primary row when its name
    # and all of these columns are identical
    "ha_content_columns": {
        "PA": ["Name", "From Zone", "Source", "To Zone", "Destination",
               "Application", "Service", "Action", "Description"],
        "CP": ["Name", "Source", "Destination", "VPN",
               "Services & Applications", "Action", "Track",
               "Install On", "Content", "Comments"],
    },
    # service name -> [protocol, first port, last port]
    "named_services": {
        "https": [["tcp", 443, 443]], "ssl": [["tcp", 443, 443]],
        "service-https": [["tcp", 443, 443]], "https_1": [["tcp", 443, 443]],
        "http": [["tcp", 80, 80]], "web-browsing": [["tcp", 80, 80]],
        "service-http": [["tcp", 80, 80]],
        "ssh": [["tcp", 22, 22]], "sftp": [["tcp", 22, 22]],
        "ftp": [["tcp", 21, 21]], "ftp-data": [["tcp", 20, 20]],
        "telnet": [["tcp", 23, 23]], "smtp": [["tcp", 25, 25]],
        "dns": [["tcp", 53, 53], ["udp", 53, 53]],
        "pop3": [["tcp", 110, 110]], "epmap": [["tcp", 135, 135]],
        "ms-rpc": [["tcp", 135, 135]], "netbios-ns": [["udp", 137, 137]],
        "netbios-dgm": [["udp", 138, 138]], "netbios-ssn": [["tcp", 139, 139]],
        "imap": [["tcp", 143, 143]],
        "snmp": [["udp", 161, 161], ["tcp", 161, 161]],
        "snmp-trap": [["udp", 162, 162], ["tcp", 162, 162]],
        "snmptrap": [["udp", 162, 162], ["tcp", 162, 162]],
        "ldap": [["tcp", 389, 389], ["udp", 389, 389]],
        "ldaps": [["tcp", 636, 636]],
        "smb": [["tcp", 445, 445]], "cifs": [["tcp", 445, 445]],
        "microsoft-ds": [["tcp", 445, 445]],
        "mssql": [["tcp", 1433, 1433]], "mssql-db": [["tcp", 1433, 1433]],
        "oracle": [["tcp", 1521, 1521]], "oracle-db": [["tcp", 1521, 1521]],
        "mysql": [["tcp", 3306, 3306]],
        "rdp": [["tcp", 3389, 3389]], "ms-rdp": [["tcp", 3389, 3389]],
        "postgres": [["tcp", 5432, 5432]], "postgresql": [["tcp", 5432, 5432]],
        "ntp": [["udp", 123, 123]], "syslog": [["udp", 514, 514]],
        "ping": [["icmp", 0, 0]], "icmp": [["icmp", 0, 0]],
        "icmp-all": [["icmp", 0, 0]],
        "domain": [["tcp", 53, 53], ["udp", 53, 53]],
        "www": [["tcp", 80, 80]], "www-http": [["tcp", 80, 80]],
        "smtps": [["tcp", 465, 465]], "submission": [["tcp", 587, 587]],
        "imaps": [["tcp", 993, 993]], "pop3s": [["tcp", 995, 995]],
        "tftp": [["udp", 69, 69]], "kerberos": [["tcp", 88, 88], ["udp", 88, 88]],
        "radius": [["udp", 1812, 1813]], "tacacs": [["tcp", 49, 49]],
        "bgp": [["tcp", 179, 179]], "nfs": [["tcp", 2049, 2049], ["udp", 2049, 2049]],
        "winrm": [["tcp", 5985, 5985]], "winrm-https": [["tcp", 5986, 5986]],
        "redis": [["tcp", 6379, 6379]], "mongodb": [["tcp", 27017, 27017]],
        "http-alt": [["tcp", 8080, 8080]], "http-proxy": [["tcp", 8080, 8080]],
        "https-alt": [["tcp", 8443, 8443]],
        "dhcp": [["udp", 67, 68]], "bootps": [["udp", 67, 67]],
        "ldap-ssl": [["tcp", 636, 636]], "netbios": [["tcp", 139, 139], ["udp", 137, 138]],
    },
    # RFC port-sheet reading. read_all_sheets: read every visible sheet
    # that has a port table (sheets named like Sample/Instructions are
    # skipped). templates: hand-made column maps for RFC formats the
    # auto-detection cannot read, e.g.
    #   {"name": "OldForm", "file_regex": "", "sheet": "Port",
    #    "header_row": 5, "data_start": 6,
    #    "columns": {"sr": "A", "src_ip": "C", "dst_ip": "G",
    #                "port": "J", "ptype": "K", "src_owner": "D",
    #                "dst_owner": "H"}}
    "rfc": {"number_digits": 9, "filename_regex": r"RFC[._\- ]*(\d{9})",
            "use_description_when_name_has_none": True,
            "read_all_sheets": True, "header_scan_rows": 60,
            "templates": []},
    "compliance_framework": "all",
    "policy": {
        # yes: a rule that combines RFC lines into src x dst x port flows
        # no single line approves is a PIR deviation (YES) | note: NO + note
        "merged_rule": "yes",
        "edited_scope": "auto",  # auto: full, fallback to +added | full | added
        "multi_rfc": "last",     # last: latest RFC in name | union | first
        # when multi_rfc=last/first gives YES but the union of every RFC in
        # the rule name approves it: union -> NO + note | review | off
        "multi_rfc_fallback": "union",
        "deny_rules": "check",   # check | skip (marked N/A)
        # a deny/drop rule wider than the RFC is not an over-permission:
        # review -> REVIEW | yes -> YES (old behaviour)
        "deny_deviation": "review",
        # RFC line with a blank Port Type (TCP assumed) and the rule only
        # differs by protocol: review -> REVIEW | strict -> YES
        "assumed_protocol": "review",
        "removed_rules": "skip", # skip | check
        "combined_row_grouping": "enabled",  # enabled | strict
    },
    # SMAX export column names (rows matched on the 9-digit RFC no.)
    # Site-specific: change base_url / tenant_id for another organisation.
    "smax": {
        "base_url": "https://serviceportal.bankofbaroda.co.in",
        "tenant_id": "246334335",
        "columns": {
        "number": ["ID", "Change ID", "Change Number", "RFC",
                   "RFC Number", "RFC No", "Number", "Request ID",
                   "Record ID"],
        "title": ["Title", "Display label", "Display Label", "Summary",
                  "Short Description", "Name"],
        "rfc_owner": ["Requestor's Email ID", "Requestor Email ID",
                      "Requester's Email ID", "RFC Owner",
                      "Change Owner", "Owner", "Requested By",
                      "Requested by", "Requester", "Created By"],
        "asset_owner": ["Asset Owner", "CI Owner", "Asset owner",
                        "Configuration Item Owner"],
        "application": ["Application", "Business Application",
                        "Application Name", "Affected Service",
                        "Service"],
        "expiry": ["Temporary Access Expiration Date", "Expiry",
                   "Expiration Date", "Expiry Date",
                   "Temp Access Expiration Date"],
    }},
    # Reviewer overrides (false positives). require_approval: an override
    # proposed by one person is used only after a second person approves
    # it (maker-checker). qa_sample_percent: share of NO rules the web UI
    # picks at random for a human to re-check (measures accuracy).
    "review": {"overrides_file": "fwaudit_overrides.json",
               "require_approval": True, "qa_sample_percent": 5},
    "checks": {"rfc_date_plausibility_days": 120,
               "expiry_warning_days": 30},
    # Asset Owner comes from the RFC port sheets (Source Owner and
    # Dest. Server Owner columns). show: both | source | destination.
    # SMAX is used only when the RFC sheet gives no owner.
    "asset_owner": {
        "show": "both", "smax_fallback": True,
        "ignore": ["na", "n/a", "nil", "none", "tbd", "-"],
    },
    "log": {"level": "INFO", "file": "fwaudit.log"},
    # AlgoSec live connector (fwaudit_algosec.py, optional companion file).
    # The password is never stored; it is asked for each session.
    # Endpoint paths can be overridden in "endpoints": {"rules": ["GET", "/afa/api/v1/rules"]}
    "algosec": {"mode": "mock", "base_url": "", "username": "",
                "verify_tls": True, "ca_file": "", "timeout": 120, "workers": 4,
                "device_filter": [], "data_dir": "algosec_data",
                "fetch_hits": True, "fetch_unused": True, "fetch_journal": True,
                "endpoints": {}},
}
# fmt: on
CONFIG_FILE = "fwaudit_config.json"
JOBS_FILE = "fwaudit_jobs.json"
AUTH_FILE = "fwaudit_auth.json"


def _dmerge(base, over):
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _dmerge(base[k], v)
        else:
            base[k] = v
    return base


def load_config(path=None):
    cfg = json.loads(json.dumps(CONFIG))
    path = path or os.path.join(tool_dir(), CONFIG_FILE)
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                user = json.load(f)
        except ValueError as e:
            raise AuditError(
                "Config file %s is not valid JSON: %s" % (path, e)
            )
        if not isinstance(user, dict):
            raise AuditError(
                "Config file %s must contain a JSON object." % path
            )
        _dmerge(cfg, user)
    elif path != os.path.join(tool_dir(), CONFIG_FILE):
        raise AuditError("Config file not found: %s" % path)
    pol = cfg["policy"]
    allowed = {
        "merged_rule": ("note", "yes"),
        "edited_scope": ("auto", "full", "added"),
        "multi_rfc": ("last", "union", "first"),
        "multi_rfc_fallback": ("union", "review", "off"),
        "deny_rules": ("check", "skip"),
        "deny_deviation": ("review", "yes"),
        "assumed_protocol": ("review", "strict"),
        "removed_rules": ("skip", "check"),
        "combined_row_grouping": ("enabled", "strict"),
    }
    for k, vals in allowed.items():
        if pol.get(k) not in vals:
            raise AuditError(
                "policy.%s must be one of %s (found %r)"
                % (k, vals, pol.get(k))
            )
    ao = cfg["asset_owner"]
    if ao.get("show") not in ("both", "source", "destination"):
        raise AuditError(
            "asset_owner.show must be both, source or destination"
            " (found %r)" % (ao.get("show"),)
        )
    names = set()
    for t in cfg["tabs"]:
        for key in ("name", "layout", "patterns"):
            if key not in t:
                raise AuditError(
                    "Every entry in 'tabs' needs name, layout and"
                    " patterns (missing %s)" % key
                )
        if t["layout"] not in ("PA", "CP"):
            raise AuditError(
                "tab %s: layout must be PA or CP" % t["name"]
            )
        if len(t["name"]) > 31 or re.search(r'[\[\]:*?/\\]', t["name"]):
            raise AuditError(
                "tab name %r is not a valid Excel sheet name"
                % t["name"]
            )
        if t["name"] in names:
            raise AuditError("duplicate tab name %r" % t["name"])
        names.add(t["name"])
    for p in cfg["risky_ports"]:
        if not (isinstance(p, int) or str(p).upper() == "ANY"):
            raise AuditError(
                "risky_ports entries must be port numbers or \"ANY\""
                " (found %r)" % (p,)
            )
    for tpl in cfg["rfc"].get("templates") or []:
        if not isinstance(tpl, dict):
            raise AuditError("rfc.templates entries must be JSON objects")
        _template_layout(tpl)
        for k in ("file_regex", "sheet"):
            if tpl.get(k):
                try:
                    re.compile(tpl[k])
                except re.error as e:
                    raise AuditError(
                        "rfc.templates %r: %s is not a valid regex: %s"
                        % (tpl.get("name", "?"), k, e)
                    )
    try:
        _EXPIRY_WARN["days"] = int(
            cfg["checks"].get("expiry_warning_days", 30)
        )
    except (TypeError, ValueError):
        raise AuditError("checks.expiry_warning_days must be a number")
    try:
        re.compile(cfg["rfc"]["filename_regex"])
    except re.error as e:
        raise AuditError(
            "rfc.filename_regex is not a valid regular expression: %s"
            % e
        )
    return cfg



AUTH_ROLES = ("Admin", "Analyst", "Viewer")
_AUTH_FAILS = {}


def _hash_pw(password, salt_hex=None, iterations=600000):
    salt = bytes.fromhex(salt_hex) if salt_hex else os.urandom(16)
    iters = int(iterations or 600000)
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iters
    )
    return salt.hex(), dk.hex(), iters


def load_auth(path=None):
    path = path or os.path.join(tool_dir(), AUTH_FILE)
    if not os.path.isfile(path):
        return {"enabled": False, "idle_minutes": 15, "users": {}}
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict):
            return {"enabled": False, "idle_minutes": 15, "users": {}}
        users = {}
        if isinstance(d.get("users"), dict):
            for u, rec in d["users"].items():
                if isinstance(rec, dict) and rec.get("salt") and rec.get("hash"):
                    role = str(rec.get("role") or "Admin").strip()
                    if role not in AUTH_ROLES:
                        role = "Admin"
                    users[str(u).strip()] = {
                        "salt": str(rec["salt"]),
                        "hash": str(rec["hash"]),
                        "iterations": int(rec.get("iterations") or 120000),
                        "role": role,
                        "created": str(rec.get("created") or ""),
                    }
        elif d.get("username") and d.get("salt") and d.get("hash"):
            users[str(d["username"]).strip()] = {
                "salt": str(d["salt"]),
                "hash": str(d["hash"]),
                "iterations": int(d.get("iterations") or 120000),
                "role": "Admin",
                "created": "",
            }
        try:
            idle_m = max(0, int(d.get("idle_minutes", 15)))
        except (TypeError, ValueError):
            idle_m = 15
        return {"enabled": bool(d.get("enabled", False)), "idle_minutes": idle_m, "users": users}
    except (OSError, ValueError):
        return {"enabled": False, "idle_minutes": 15, "users": {}}


def _write_auth(data, path=None):
    path = path or os.path.join(tool_dir(), AUTH_FILE)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return data


def save_auth_enabled(enabled, path=None):
    cur = load_auth(path)
    if enabled and not cur["users"]:
        raise AuditError(
            "Add at least one user before enabling sign-in."
        )
    if enabled and not any(u.get("role") == "Admin" for u in cur["users"].values()):
        raise AuditError(
            "At least one Admin user is required before enabling sign-in."
        )
    cur["enabled"] = bool(enabled)
    return _write_auth(cur, path)


def set_idle_minutes(minutes, path=None):
    try:
        m = max(0, int(minutes))
    except (TypeError, ValueError):
        raise AuditError("Idle minutes must be a whole number (0 = never).")
    cur = load_auth(path)
    cur["idle_minutes"] = m
    return _write_auth(cur, path)


def add_or_update_user(username, password, role="Admin", path=None):
    uname = username.strip()
    if not uname or not password:
        raise AuditError("Both username and password are required.")
    if role not in AUTH_ROLES:
        raise AuditError("Role must be one of %s." % (AUTH_ROLES,))
    cur = load_auth(path)
    existing = next(
        (k for k in cur["users"] if k.lower() == uname.lower()), None
    )
    created = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    if existing:
        created = cur["users"][existing].get("created") or created
        if existing != uname:
            del cur["users"][existing]
    salt_hex, pw_hash, iters = _hash_pw(password)
    cur["users"][uname] = {
        "salt": salt_hex,
        "hash": pw_hash,
        "iterations": iters,
        "role": role,
        "created": created,
    }
    return _write_auth(cur, path)


def set_user_role(username, role, path=None):
    if role not in AUTH_ROLES:
        raise AuditError("Role must be one of %s." % (AUTH_ROLES,))
    cur = load_auth(path)
    hit = next((k for k in cur["users"] if k.lower() == username.strip().lower()), None)
    if not hit:
        raise AuditError("User %r not found." % username)
    if cur["users"][hit].get("role") == "Admin" and role != "Admin":
        admins = [k for k, v in cur["users"].items() if v.get("role") == "Admin"]
        if len(admins) <= 1 and cur["enabled"]:
            raise AuditError("Cannot demote the last Admin while sign-in is enabled.")
    cur["users"][hit]["role"] = role
    return _write_auth(cur, path)


def get_user_role(username, path=None):
    auth = load_auth(path)
    if not auth["enabled"]:
        return "Admin"
    rec = next((v for k, v in auth["users"].items() if k.lower() == (username or "").strip().lower()), None)
    return rec.get("role", "Viewer") if rec else "Viewer"


def remove_auth_user(username, path=None):
    uname = username.strip()
    cur = load_auth(path)
    hit = next((k for k in cur["users"] if k.lower() == uname.lower()), None)
    if hit:
        if cur["enabled"] and len(cur["users"]) <= 1:
            raise AuditError(
                "Cannot remove the last user while sign-in is enabled."
            )
        if cur["enabled"] and cur["users"][hit].get("role") == "Admin":
            admins = [k for k, v in cur["users"].items() if v.get("role") == "Admin"]
            if len(admins) <= 1:
                raise AuditError("Cannot remove the last Admin while sign-in is enabled.")
        del cur["users"][hit]
    return _write_auth(cur, path)


def _lockout_path(auth_path=None):
    base = os.path.dirname(os.path.abspath(auth_path)) if auth_path else tool_dir()
    return os.path.join(base, "fwaudit_lockout.json")


def _load_lockout(auth_path=None):
    lp = _lockout_path(auth_path)
    if os.path.isfile(lp):
        try:
            with open(lp, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                return d
        except (OSError, ValueError):
            pass
    return {}


def _save_lockout(data, auth_path=None):
    try:
        with open(_lockout_path(auth_path), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except OSError:
        pass


def verify_auth(username, password, path=None):
    import time
    auth = load_auth(path)
    if not auth["enabled"]:
        return True
    uname = username.strip().lower()
    locks = _load_lockout(path)
    st = locks.get(uname) or _AUTH_FAILS.get(uname) or {"count": 0, "until": 0.0}
    now = time.time()
    if now < float(st.get("until", 0.0)):
        record_system_event(username.strip(), "-", "Auth", "LOGIN_LOCKOUT", "FAILED", "Account temporarily locked after 5 failed attempts.")
        return False
    rec = next(
        (v for k, v in auth["users"].items() if k.lower() == uname),
        None,
    )
    if not rec or not rec.get("salt") or not rec.get("hash"):
        st["count"] = int(st.get("count", 0)) + 1
        if st["count"] >= 5:
            st["until"] = now + 30.0
        _AUTH_FAILS[uname] = st
        locks[uname] = st
        _save_lockout(locks, path)
        log.warning("Failed sign-in attempt for unknown user %r", username)
        record_system_event(username.strip(), "-", "Auth", "LOGIN_ATTEMPT", "FAILED", "Unknown user or missing credentials.")
        return False
    _, dk_hex, _ = _hash_pw(password, rec["salt"], rec.get("iterations", 120000))
    ok = hmac.compare_digest(dk_hex, rec["hash"])
    if ok:
        _AUTH_FAILS.pop(uname, None)
        if uname in locks:
            locks.pop(uname, None)
            _save_lockout(locks, path)
        log.info("User %r signed in (%s)", username.strip(), rec.get("role", "Viewer"))
        record_system_event(username.strip(), rec.get("role", "Viewer"), "Auth", "LOGIN_SIGN_IN", "SUCCESS", "Signed in to PolicyPulse console.")
    else:
        record_system_event(username.strip(), rec.get("role", "Viewer"), "Auth", "LOGIN_ATTEMPT", "FAILED", "Incorrect password.")
        st["count"] = int(st.get("count", 0)) + 1
        if st["count"] >= 5:
            st["until"] = now + 30.0
        _AUTH_FAILS[uname] = st
        locks[uname] = st
        _save_lockout(locks, path)
        log.warning("Failed sign-in attempt for user %r (count=%d)", username, st["count"])
    return ok


def load_job_log(path=None):
    path = path or os.path.join(tool_dir(), JOBS_FILE)
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def append_job_log(entry, path=None):
    path = path or os.path.join(tool_dir(), JOBS_FILE)
    jobs = load_job_log(path)
    jobs.insert(0, entry)
    jobs = jobs[:200]
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(jobs, f, indent=2)
    except OSError:
        pass
    return jobs


def pattern_matches(pattern, text):
    if pattern.lower().startswith("re:"):
        return re.search(pattern[3:], text, re.I) is not None
    return (
        re.search(
            r'(?<![0-9A-Za-z])' + re.escape(pattern) + r'(?![0-9])',
            text,
            re.I,
        )
        is not None
    )


def setup_logging(cfg=None, console=True, extra_handler=None):
    lc = (cfg or CONFIG).get("log", {})
    root = logging.getLogger("fwaudit")
    root.setLevel(
        getattr(
            logging, str(lc.get("level", "INFO")).upper(), logging.INFO
        )
    )
    for h in list(root.handlers):
        root.removeHandler(h)
    root.propagate = False
    rel = lc.get("file", "fwaudit.log")
    path = rel if os.path.isabs(rel) else os.path.join(tool_dir(), rel)
    used = None
    for cand in (
        path,
        os.path.join(tempfile.gettempdir(), "fwaudit.log"),
    ):
        try:
            fh = logging.FileHandler(cand, encoding="utf-8")
            fh.setFormatter(
                logging.Formatter(
                    "%(asctime)s %(levelname)-7s %(name)s: %(message)s",
                    "%Y-%m-%d %H:%M:%S",
                )
            )
            root.addHandler(fh)
            used = cand
            break
        except (OSError, IOError):
            continue
    if console:
        ch = logging.StreamHandler(sys.stdout)
        ch.setFormatter(logging.Formatter("%(message)s"))
        root.addHandler(ch)
    if extra_handler is not None:
        root.addHandler(extra_handler)
    return used


log = logging.getLogger("fwaudit")


# === xlsx reader (zipfile + xml only) ===
_NS = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
_OFF = 'http://schemas.openxmlformats.org/officeDocument/2006'
_NSR = '{%s/relationships}' % _OFF
_NSP = '{http://schemas.openxmlformats.org/package/2006/relationships}'
_BUILTIN_DATE = set(
    list(range(14, 23))
    + list(range(27, 37))
    + list(range(45, 48))
    + list(range(50, 59))
)


def _is_date_format(code):
    code = re.sub(r'"[^"]*"|\\.|\[[^\]]*\]|_.|\*.', '', code)
    return re.search(r'[dmyhs]', code, re.I) is not None


def _split_ref(ref):
    m = re.match(r'([A-Za-z]+)(\d+)$', ref)
    n = 0
    for ch in m.group(1).upper():
        n = n * 26 + ord(ch) - 64
    return n, int(m.group(2))


def _si_text(si):
    if si is None:
        return None
    parts = []
    for node in si:
        if node.tag == _NS + 't':
            parts.append(node.text or '')
        elif node.tag == _NS + 'r':
            parts.extend(t.text or '' for t in node.findall(_NS + 't'))
    return ''.join(parts).replace('x005F_', '')


def _safe_xml_bytes(z, member, max_bytes=80 * 1024 * 1024):
    info = z.getinfo(member)
    if info.file_size > max_bytes:
        raise AuditError("Workbook member %s exceeds safe size limit (%d bytes)" % (member, info.file_size))
    raw = z.read(member)
    head = raw[:4096].upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise AuditError("Workbook member %s contains disallowed DOCTYPE/ENTITY XML declaration" % member)
    return raw



_XLS_CONV_CACHE = {}

def _ensure_xlsx_if_xls(path):
    """Auto-convert legacy/HTML .xls files to .xlsx (ZIP pass-through, HTML-table parser, or Windows Excel COM)."""
    if not path or not path.lower().endswith(".xls"):
        return path
    ap = os.path.abspath(path)
    cached = _XLS_CONV_CACHE.get(ap)
    if cached and os.path.isfile(cached):
        return cached
    try:
        with open(ap, "rb") as f:
            head = f.read(512)
    except OSError:
        return path
    # 1) Already a ZIP/XLSX disguised as .xls
    if head[:2] == b"PK":
        return path
    # 2) HTML-table disguised as .xls (common in AlgoSec / SMAX exports)
    hlow = head.lstrip().lower()
    if b"<html" in hlow or b"<table" in hlow or b"<!doctype html" in hlow:
        import html.parser as _hp

        class _TblParser(_hp.HTMLParser):
            def __init__(self):
                super().__init__()
                self.sheets = []
                self.rows, self.row, self.cell, self.in_td = [], [], [], False

            def handle_starttag(self, tag, attrs):
                t = tag.lower()
                if t == "table":
                    self.rows = []
                elif t == "tr":
                    self.row = []
                elif t in ("td", "th"):
                    self.in_td, self.cell = True, []

            def handle_endtag(self, tag):
                t = tag.lower()
                if t in ("td", "th") and self.in_td:
                    self.in_td = False
                    self.row.append("".join(self.cell).strip())
                elif t == "tr" and self.row:
                    self.rows.append(self.row)
                elif t == "table" and self.rows:
                    self.sheets.append(self.rows)

            def handle_data(self, data):
                if self.in_td:
                    self.cell.append(data)

        with open(ap, "r", encoding="utf-8", errors="replace") as hf:
            tp = _TblParser()
            tp.feed(hf.read())
        if tp.sheets:
            bk = Book()
            for idx, tbl in enumerate(tp.sheets, 1):
                ws = bk.sheet("Sheet%d" % idx)
                for ri, row in enumerate(tbl, 1):
                    for ci, val in enumerate(row, 1):
                        if val:
                            ws.put(ri, ci, val)
            out_x = os.path.join(tempfile.gettempdir(), "fwaudit_xls_%s.xlsx" % hashlib.sha256(ap.encode("utf-8", "replace")).hexdigest()[:12])
            bk.save(out_x)
            _XLS_CONV_CACHE[ap] = out_x
            return out_x
    # 3) Binary BIFF8 .xls on Windows via cscript + Excel COM
    if os.name == "nt":
        import subprocess as _sp
        out_x = os.path.join(tempfile.gettempdir(), "fwaudit_xls_%s.xlsx" % hashlib.sha256(ap.encode("utf-8", "replace")).hexdigest()[:12])
        vbs_p = out_x + ".vbs"
        vbs = (
            'Set xl = CreateObject("Excel.Application")\n'
            'xl.DisplayAlerts = False\n'
            'xl.Visible = False\n'
            'Set wb = xl.Workbooks.Open(WScript.Arguments(0), 0, True)\n'
            'wb.SaveAs WScript.Arguments(1), 51\n'
            'wb.Close False\n'
            'xl.Quit\n'
        )
        try:
            with open(vbs_p, "w", encoding="ascii", errors="replace") as vf:
                vf.write(vbs)
            res = _sp.run(["cscript.exe", "//Nologo", vbs_p, ap, out_x], capture_output=True, text=True, timeout=45)
            if res.returncode == 0 and os.path.isfile(out_x):
                _XLS_CONV_CACHE[ap] = out_x
                return out_x
        except Exception:
            pass
        finally:
            try:
                os.remove(vbs_p)
            except OSError:
                pass
    return path


class XlsxBook(object):

    def __init__(self, path):
        path = _ensure_xlsx_if_xls(path)
        self.path = path
        try:
            self.z = zipfile.ZipFile(path, 'r')
            wb = ET.fromstring(_safe_xml_bytes(self.z, 'xl/workbook.xml'))
            rels = ET.fromstring(
                _safe_xml_bytes(self.z, 'xl/_rels/workbook.xml.rels')
            )
        except (
            zipfile.BadZipFile,
            KeyError,
            ET.ParseError,
            OSError,
        ) as e:
            raise AuditError(
                "Cannot open %s as an Excel (.xlsx) workbook (%s)"
                % (os.path.basename(path), e)
            )
        targets = {}
        for r in rels.findall(_NSP + 'Relationship'):
            t = r.get('Target', '')
            targets[r.get('Id')] = (
                t.lstrip('/')
                if t.startswith('/')
                else posixpath.normpath('xl/' + t)
            )
        pr = wb.find(_NS + 'workbookPr')
        self.epoch1904 = pr is not None and pr.get('date1904') in (
            '1',
            'true',
        )
        self.sheets = []
        for s in wb.find(_NS + 'sheets'):
            self.sheets.append(
                (
                    s.get('name'),
                    s.get('state', 'visible') == 'visible',
                    targets.get(s.get(_NSR + 'id')),
                )
            )
        self.sst = []
        if 'xl/sharedStrings.xml' in self.z.namelist():
            for si in ET.fromstring(
                _safe_xml_bytes(self.z, 'xl/sharedStrings.xml')
            ).findall(_NS + 'si'):
                self.sst.append(_si_text(si))
        self.date_xf = set()
        if 'xl/styles.xml' in self.z.namelist():
            st = ET.fromstring(_safe_xml_bytes(self.z, 'xl/styles.xml'))
            custom = {}
            nf = st.find(_NS + 'numFmts')
            for n in (nf if nf is not None else []):
                custom[int(n.get('numFmtId'))] = n.get('formatCode', '')
            xfs = st.find(_NS + 'cellXfs')
            for i, xf in enumerate(xfs if xfs is not None else []):
                fid = int(xf.get('numFmtId', 0))
                if fid in custom:
                    if _is_date_format(custom[fid]):
                        self.date_xf.add(i)
                elif fid in _BUILTIN_DATE:
                    self.date_xf.add(i)

    def names(self):
        return [s[0] for s in self.sheets]

    def visible_names(self):
        return [s[0] for s in self.sheets if s[1]]

    def close(self):
        self.z.close()

    def _serial(self, v):
        base = (
            datetime.datetime(1904, 1, 1)
            if self.epoch1904
            else datetime.datetime(1899, 12, 30)
        )
        try:
            whole = int(v)
            return base + datetime.timedelta(
                days=whole, seconds=round((v - whole) * 86400)
            )
        except (OverflowError, ValueError):
            return v

    def rows(self, name, expand_merges=False):
        part = next((s[2] for s in self.sheets if s[0] == name), None)
        if part is None or part not in self.z.namelist():
            return []
        root = ET.fromstring(_safe_xml_bytes(self.z, part))
        sd = root.find(_NS + 'sheetData')
        cells, maxc, maxr, rno = {}, 0, 0, 0
        for row in (sd if sd is not None else []):
            rno = int(row.get('r') or rno + 1)
            cno = 0
            for c in row:
                if c.get('r'):
                    cno = _split_ref(c.get('r'))[0]
                else:
                    cno += 1
                t, v = c.get('t'), c.find(_NS + 'v')
                if t == 'inlineStr':
                    val = _si_text(c.find(_NS + 'is'))
                elif v is None or v.text is None:
                    val = None
                elif t == 's':
                    val = self.sst[int(v.text)]
                elif t in ('str', 'e'):
                    val = v.text
                elif t == 'b':
                    val = bool(int(v.text))
                elif t == 'd':
                    try:
                        val = datetime.datetime.strptime(
                            v.text[:19], '%Y-%m-%dT%H:%M:%S'
                        )
                    except ValueError:
                        val = v.text
                else:
                    try:
                        val = (
                            float(v.text)
                            if ('.' in v.text or 'E' in v.text.upper())
                            else int(v.text)
                        )
                    except ValueError:
                        val = v.text
                if (
                    isinstance(val, (int, float))
                    and int(c.get('s', 0)) in self.date_xf
                ):
                    val = self._serial(val)
                if val is None:
                    continue
                cells.setdefault(rno, {})[cno] = val
                maxc = max(maxc, cno)
                maxr = max(maxr, rno)
        if expand_merges:
            mc = root.find(_NS + 'mergeCells')
            for m in (mc if mc is not None else []):
                ref = m.get('ref', '')
                if ':' not in ref:
                    continue
                a_ref, b_ref = ref.split(':', 1)
                c1, r1 = _split_ref(a_ref)
                c2, r2 = _split_ref(b_ref)
                top_val = cells.get(r1, {}).get(c1)
                if top_val is not None:
                    for rr in range(r1, r2 + 1):
                        for cc in range(c1, c2 + 1):
                            if cc not in cells.get(rr, {}):
                                cells.setdefault(rr, {})[cc] = top_val
                    maxc = max(maxc, c2)
                    maxr = max(maxr, r2)
        return [
            [cells.get(r, {}).get(c) for c in range(1, maxc + 1)]
            for r in range(1, maxr + 1)
        ]


# === IP / port / service parsing ===
MAXIP = 2**32 - 1
IPV4 = r'\d{1,3}(?:\.\d{1,3}){3}'
_FULL_RANGE = re.compile(
    r'(?<![\d.])(%s)\s*(?:-|\u2013|\u2014|\bto\b)\s*(%s)(?![\d.])'
    % (IPV4, IPV4),
    re.I,
)
_SHORT_RANGE = re.compile(
    r'(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})\s*(?:-|\u2013|\u2014|\bto\b)'
    r'\s*(\d{1,3})(?![\d.])',
    re.I,
)
_CIDR_OR_IP = re.compile(
    r'(?<![\d.])(%s)(?:\s*/\s*(\d{1,2})(?![\d.]))?(?![\d.])' % IPV4
)
_MASK_NET = re.compile(
    r'(?<![\d.])(%s)\s*(?:/|\s+)\s*(255\.(?:\d{1,3}\.){2}\d{1,3}|254\.0\.0\.0|252\.0\.0\.0|248\.0\.0\.0|240\.0\.0\.0|224\.0\.0\.0|192\.0\.0\.0|128\.0\.0\.0)(?![\d.])'
    % IPV4
)


def clean(v):
    if v is None:
        return ''
    return (
        str(v)
        .replace('_x000D_', '')
        .replace('\xa0', ' ')
        .replace('\r', '')
    )


def ip2i(s):
    parts = s.split('.')
    if len(parts) != 4:
        raise ValueError(s)
    n = 0
    for p in parts:
        v = int(p)
        if v > 255:
            raise ValueError(s)
        n = (n << 8) | v
    return n


def i2ip(i):
    return '%d.%d.%d.%d' % (
        (i >> 24) & 255,
        (i >> 16) & 255,
        (i >> 8) & 255,
        i & 255,
    )


def _ivmerge(iv):
    out = []
    for a, b in sorted(iv):
        if out and a <= out[-1][1] + 1:
            if b > out[-1][1]:
                out[-1] = (out[-1][0], b)
        else:
            out.append((a, b))
    return out


def _subtract(a, b):
    out, j = [], 0
    for s, e in a:
        cur = s
        while j < len(b) and b[j][1] < cur:
            j += 1
        k = j
        while k < len(b) and b[k][0] <= e:
            bs, be = b[k]
            if bs > cur:
                out.append((cur, bs - 1))
            cur = max(cur, be + 1)
            if cur > e:
                break
            k += 1
        if cur <= e:
            out.append((cur, e))
    return out


class IPSet(object):
    __slots__ = ('iv',)

    def __init__(self, iv=()):
        self.iv = _ivmerge(iv)

    @classmethod
    def any(cls):
        return cls([(0, MAXIP)])

    def __bool__(self):
        return bool(self.iv)

    def __or__(self, o):
        return IPSet(self.iv + o.iv)

    union = __or__

    def __sub__(self, o):
        return IPSet(_subtract(self.iv, o.iv))

    def __and__(self, o):
        return IPSet(_subtract(self.iv, _subtract(self.iv, o.iv)))

    def __eq__(self, o):
        return isinstance(o, IPSet) and self.iv == o.iv

    def __hash__(self):
        return hash(tuple(self.iv))

    def count(self):
        return sum(b - a + 1 for a, b in self.iv)

    def is_any(self):
        return self.iv == [(0, MAXIP)]

    def overlaps(self, o):
        return bool(self & o)

    def fmt(self, limit=6):
        if self.is_any():
            return 'ANY'
        parts = [
            i2ip(a) if a == b else '%s-%s' % (i2ip(a), i2ip(b))
            for a, b in self.iv
        ]
        s = ', '.join(parts[:limit])
        return s + (
            ' ...(+%d more)' % (len(parts) - limit)
            if len(parts) > limit
            else ''
        )

    def summary(self, limit=5):
        n = self.count()
        return '%d IP%s: %s' % (
            n,
            '' if n == 1 else 's',
            self.fmt(limit),
        )


_V6_CAND = re.compile(r'(?<![\w:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:/\d{1,3})?)(?![\w:])')


def ipv6_tokens(text):
    """IPv6 addresses/networks found in text. IPv6 is not compared yet,
    so callers report these as 'not checked' instead of dropping them."""
    out = []
    for m in _V6_CAND.finditer(clean(text)):
        tok = m.group(1)
        try:
            ipaddress.ip_network(tok, strict=False)
        except ValueError:
            continue
        if ":" in tok and tok not in out:
            out.append(tok)
    return out


_IP_TEXT_CACHE = {}

def parse_ip_text(text):
    k = text if isinstance(text, str) else str(text or "")
    hit = _IP_TEXT_CACHE.get(k)
    if hit is not None:
        return IPSet(list(hit.iv))
    res = _parse_ip_text_uncached(k)
    if len(_IP_TEXT_CACHE) < 32768:
        _IP_TEXT_CACHE[k] = IPSet(list(res.iv))
    return res

def _parse_ip_text_uncached(text):
    text = clean(text)
    iv = []

    def _full(m):
        try:
            a, b = ip2i(m.group(1)), ip2i(m.group(2))
            iv.append((min(a, b), max(a, b)))
        except ValueError:
            pass
        return ' '

    text = _FULL_RANGE.sub(_full, text)

    def _mask(m):
        try:
            net = ipaddress.IPv4Network((m.group(1), m.group(2)), strict=False)
            iv.append((int(net.network_address), int(net.broadcast_address)))
            return ' '
        except ValueError:
            return m.group(0)

    text = _MASK_NET.sub(_mask, text)

    def _short(m):
        lo, hi = int(m.group(2)), int(m.group(3))
        if lo <= hi <= 255:
            iv.append(
                (
                    ip2i(m.group(1) + m.group(2)),
                    ip2i(m.group(1) + m.group(3)),
                )
            )
            return ' '
        return m.group(0)

    text = _SHORT_RANGE.sub(_short, text)
    for m in _CIDR_OR_IP.finditer(text):
        try:
            if m.group(2):
                bits = int(m.group(2))
                if bits > 32:
                    continue
                base, size = ip2i(m.group(1)), 1 << (
                    32 - int(m.group(2))
                )
                start = base - (base % size)
                iv.append((start, start + size - 1))
            else:
                a = ip2i(m.group(1))
                iv.append((a, a))
        except ValueError:
            continue
    return IPSet(iv)


class PortSet(object):
    __slots__ = ('d',)

    def __init__(self, items=()):
        d = {}
        for proto, lo, hi in items:
            d.setdefault(proto, []).append((lo, hi))
        self.d = dict((p, _ivmerge(v)) for p, v in d.items())

    @classmethod
    def from_dict(cls, d):
        o = cls()
        o.d = dict((p, v) for p, v in d.items() if v)
        return o

    def items(self):
        return [
            (p, a, b) for p, v in sorted(self.d.items()) for a, b in v
        ]

    def __bool__(self):
        return any(self.d.values())

    def __or__(self, o):
        r = dict((p, list(v)) for p, v in self.d.items())
        for p, v in o.d.items():
            r.setdefault(p, []).extend(v)
        return PortSet.from_dict(
            dict((p, _ivmerge(v)) for p, v in r.items())
        )

    def __sub__(self, o):
        return PortSet.from_dict(
            dict(
                (p, _subtract(v, o.d.get(p, [])))
                for p, v in self.d.items()
            )
        )

    def __and__(self, o):
        return PortSet.from_dict(
            dict(
                (p, _subtract(v, _subtract(v, o.d.get(p, []))))
                for p, v in self.d.items()
            )
        )

    def __eq__(self, o):
        return isinstance(o, PortSet) and self.d == o.d

    def __hash__(self):
        return hash(tuple(self.items()))

    def overlaps(self, o):
        return bool(self & o)

    def count(self):
        return sum(b - a + 1 for v in self.d.values() for a, b in v)

    def contains(self, port, proto=None):
        for p, v in self.d.items():
            if (proto and p != proto) or p == 'icmp':
                continue
            if any(a <= port <= b for a, b in v):
                return True
        return False

    def is_everything(self):
        return all(
            self.d.get(p) == [(1, 65535)] for p in ('tcp', 'udp')
        )

    def fmt(self):
        if not self:
            return ''
        if self.is_everything():
            return 'ANY (tcp+udp 1-65535)'
        parts = []
        for proto, v in sorted(self.d.items()):
            if proto == 'icmp':
                parts.append('icmp')
            else:
                parts.append(
                    proto
                    + '/'
                    + ','.join(
                        str(a) if a == b else '%d-%d' % (a, b)
                        for a, b in v
                    )
                )
        return ' '.join(parts)


_PROTO = r'(tcp|udp)'


def _ptype_protos(ptype):
    t = clean(ptype).lower()
    pr = [p for p in ('tcp', 'udp') if p in t]
    if 'icmp' in t:
        pr.append('icmp')
    if ('both' in t or 'all' in t) and not pr:
        pr = ['tcp', 'udp']
    return pr



def _resolve_named_or_kv_service(tl, default_protos, named):
    """Resolve named services, proto/service pairs (udp/dns), and name=port tokens (ssh=22, DNS=53)."""
    s = re.sub(r'^(?:service|svc)[-_]', '', tl.strip())
    if tl in named:
        return [tuple(x) for x in named[tl]]
    if s in named:
        return [tuple(x) for x in named[s]]
    mp_pre = re.fullmatch(r'(tcp|udp)\s*[/:_\- ]\s*([a-z0-9\-_]+)', tl)
    if mp_pre:
        pr, nm = mp_pre.group(1), re.sub(r'^(?:service|svc)[-_]', '', mp_pre.group(2))
        if nm in named:
            hits = [(pr, lo, hi) for p, lo, hi in named[nm] if p == pr]
            return hits or [(pr, lo, hi) for _, lo, hi in named[nm]]
    mp_suf = re.fullmatch(r'([a-z0-9\-_]+)\s*[/:_\- ]\s*(tcp|udp)', tl)
    if mp_suf:
        nm, pr = re.sub(r'^(?:service|svc)[-_]', '', mp_suf.group(1)), mp_suf.group(2)
        if nm in named:
            hits = [(pr, lo, hi) for p, lo, hi in named[nm] if p == pr]
            return hits or [(pr, lo, hi) for _, lo, hi in named[nm]]
    mkv = re.fullmatch(r'([a-z][a-z0-9\-_]*)\s*(?:=|:|\s|-|/)\s*(\d{1,5})(?:\s*-\s*(\d{1,5}))?', tl)
    if mkv:
        nm = re.sub(r'^(?:service|svc)[-_]', '', mkv.group(1))
        if nm in ("tcp", "udp", "icmp", "obj_tcp", "obj_udp"):
            return None
        lo = int(mkv.group(2))
        hi = int(mkv.group(3)) if mkv.group(3) else lo
        if 0 <= lo <= hi <= 65535:
            if nm in named:
                p_list = sorted(set(p for p, _, _ in named[nm] if p in ("tcp", "udp"))) or list(default_protos)
            else:
                p_list = list(default_protos)
            return [(p, lo, hi) for p in p_list]
    return None


def parse_rfc_ports(cell, ptype=None):
    protos = _ptype_protos(ptype)
    assumed = not protos
    if assumed:
        protos = ['tcp']
    items, unknown = [], []
    for tok in re.split(
        r'[\n\r,;&|]+|\band\b', clean(cell), flags=re.I
    ):
        tok = tok.strip()
        if not tok or tok.upper() in ('N/A', 'NA', '-', 'NIL'):
            continue
        tl = tok.lower()
        if tl in ('any', 'all'):
            items += [('tcp', 1, 65535), ('udp', 1, 65535)]
            continue
        if tl in ('icmp', 'ping'):
            items.append(('icmp', 0, 0))
            continue
        mp = re.match(r'^[^()]+\(\s*([0-9,\s/\-]+)\s*\)$', tl)
        if mp:
            inner = mp.group(1)
            for sub in re.split(r'[,/\s]+', inner):
                sub = sub.strip()
                if not sub:
                    continue
                rm = re.fullmatch(r'(\d+)\s*-\s*(\d+)', sub)
                if rm:
                    lo, hi = int(rm.group(1)), int(rm.group(2))
                    for p in protos:
                        items.append((p, min(lo, hi), max(lo, hi)))
                elif sub.isdigit():
                    for p in protos:
                        items.append((p, int(sub), int(sub)))
            continue
        _ns_hits = _resolve_named_or_kv_service(tl, protos, CONFIG.get("named_services", {}))
        if _ns_hits:
            items += _ns_hits
            continue
        m = re.fullmatch(
            _PROTO + r'\s*[/:_\- ]\s*(\d+)(?:\s*(?:-|to)\s*(\d+))?', tl
        )
        if m:
            lo = int(m.group(2))
            items.append(
                (m.group(1), lo, int(m.group(3)) if m.group(3) else lo)
            )
            continue
        m = re.fullmatch(
            r'(\d+)(?:\s*(?:-|to)\s*(\d+))?\s*[/:_\- ]?\s*\(?'
            + _PROTO
            + r'\)?',
            tl,
        )
        if m:
            lo = int(m.group(1))
            items.append(
                (m.group(3), lo, int(m.group(2)) if m.group(2) else lo)
            )
            continue
        m = re.fullmatch(r'(\d+)\s*(?:-|\u2013|to)\s*(\d+)', tl)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            for p in protos:
                items.append((p, min(lo, hi), max(lo, hi)))
            continue
        if re.fullmatch(r'\d+', tl):
            for p in protos:
                items.append((p, int(tl), int(tl)))
            continue
        if re.fullmatch(r'\d+(?:\s*[/\s]\s*\d+)+', tl):
            for n in re.split(r'[/\s]+', tl):
                for p in protos:
                    items.append((p, int(n), int(n)))
            continue
        unknown.append(tok)
    items = [
        (p, lo, hi) for p, lo, hi in items if 0 <= lo <= hi <= 65535
    ]
    return PortSet(items), unknown, assumed


class ServiceResult(object):
    def __init__(self):
        self.ports = PortSet()
        self.unresolved = []
        self.low = []
        self.any_service = False
        self.negated_src = False
        self.negated_dst = False
        self.tokens = []


def split_marked(cell):
    out, pending = [], ''
    for line in clean(cell).split('\n'):
        t = line.strip()
        if not t:
            continue
        if t in ('+', '-'):
            pending = t
            continue
        m = re.match(r'^([+-])\s+(.*)$', t)
        if m:
            out.append((m.group(1), m.group(2).strip()))
        else:
            out.append((pending, t))
            pending = ''
    return out


def after_state(cell):
    return [t for m, t in split_marked(cell) if m != '-']


def added_only(cell):
    return [t for m, t in split_marked(cell) if m == '+']


def has_markers(cell):
    return any(m for m, _ in split_marked(cell))


_SVC_CACHE = {}

def parse_services(tokens, named=None):
    if named is None or named is CONFIG["named_services"]:
        ck = tuple(tokens)
        hit = _SVC_CACHE.get(ck)
        if hit is not None:
            cp = ServiceResult()
            cp.tokens = list(hit.tokens)
            cp.any_service = hit.any_service
            cp.unresolved = list(hit.unresolved)
            cp.low = list(hit.low)
            cp.ports = PortSet(hit.ports.items())
            return cp
        res = _parse_services_uncached(tokens, CONFIG["named_services"])
        if len(_SVC_CACHE) < 16384:
            cp = ServiceResult()
            cp.tokens = list(res.tokens)
            cp.any_service = res.any_service
            cp.unresolved = list(res.unresolved)
            cp.low = list(res.low)
            cp.ports = PortSet(res.ports.items())
            _SVC_CACHE[ck] = cp
        return res
    return _parse_services_uncached(tokens, named)

def _parse_services_uncached(tokens, named=None):
    named = CONFIG["named_services"] if named is None else named
    res = ServiceResult()
    res.tokens = list(tokens)
    items = []
    for t in tokens:
        t = re.sub(r'^[+-]\s*', '', t.strip())
        tl = t.lower().strip()
        if not tl:
            continue
        if tl == 'any':
            res.any_service = True
            items += [('tcp', 1, 65535), ('udp', 1, 65535)]
            continue
        if tl == 'application-default':
            res.unresolved.append(t)
            continue
        _ns_hits = _resolve_named_or_kv_service(tl, ['tcp'], named)
        if _ns_hits:
            items += _ns_hits
            continue
        m = re.fullmatch(
            r'(?:obj_)?(tcp|udp)[_\- /:]*(\d+)(?:-(\d+))?', tl
        )
        if m:
            lo = int(m.group(2))
            items.append(
                (m.group(1), lo, int(m.group(3)) if m.group(3) else lo)
            )
            continue
        m = re.fullmatch(r'(\d+)(?:-(\d+))?[_\- /]*(tcp|udp)', tl)
        if m:
            lo = int(m.group(1))
            items.append(
                (m.group(3), lo, int(m.group(2)) if m.group(2) else lo)
            )
            continue
        if re.fullmatch(r'dm_inline_(?:tcp|udp)_\d+', tl):
            res.unresolved.append(t)
            continue
        m_rng = re.fullmatch(r'(?:obj_)?(tcp|udp)[_\- /:]+(\d{1,5})[_\-](\d{1,5})(?:[_\-].*)?', tl)
        if m_rng:
            lo, hi = int(m_rng.group(2)), int(m_rng.group(3))
            if 0 <= lo <= hi <= 65535:
                items.append((m_rng.group(1), lo, hi))
                continue
        m = re.search(r'_(tcp|udp)_(\d+)(?:_\d+)?$', tl)
        if m and int(m.group(2)) <= 65535:
            items.append((m.group(1), int(m.group(2)), int(m.group(2))))
            res.low.append(t)
            continue
        m_cust = re.fullmatch(r'[a-z][a-z0-9\-_]*?[_\-](\d{1,5})(?:[_\-](\d{1,5}))?', tl)
        if m_cust:
            lo = int(m_cust.group(1))
            hi = int(m_cust.group(2)) if m_cust.group(2) else lo
            if 1 <= lo <= hi <= 65535:
                pr_c = "udp" if "udp" in tl else "tcp"
                items.append((pr_c, lo, hi))
                res.low.append(t)
                continue
        res.unresolved.append(t)
    res.ports = PortSet(
        [(p, lo, hi) for p, lo, hi in items if 0 <= lo <= hi <= 65535]
    )
    return res


class AddrResult(object):
    def __init__(self):
        self.ips = IPSet()
        self.added = IPSet()
        self.marked = False
        self.unresolved = []
        self.any_addr = False
        self.negated = False


_NAME_WITH_IP = re.compile(
    r'^\w{1,4}_\d{1,3}(?:\.\d{1,3}){3}(?:-\d{1,3}(?:\.\d{1,3}){0,3})?$'
)



def _extract_ip_from_object_name(tok):
    """Extract IP/CIDR/range embedded in firewall object names like HOST-10.10.1.5 or NET_10_20_0_0_24."""
    t = (tok or "").strip()
    if not t or t.lower() == "any":
        return IPSet()
    # Underscore CIDR: NET_10_20_0_0_24 -> 10.20.0.0/24
    mu = re.search(r'(?<!\d)(\d{1,3})_(\d{1,3})_(\d{1,3})_(\d{1,3})(?:_(\d{1,2}))?(?!\d)', t)
    if mu:
        cand = "%s.%s.%s.%s" % mu.groups()[:4]
        if mu.group(5):
            cand += "/" + mu.group(5)
        s = parse_ip_text(cand)
        if s:
            return s
    # Dotted IP/CIDR/range with underscore mask: NET_10.20.0.0_24 -> 10.20.0.0/24
    md = re.search(r'(?<!\d)(\d{1,3}(?:\.\d{1,3}){3})_(\d{1,2})(?!\d)', t)
    if md:
        s = parse_ip_text("%s/%s" % (md.group(1), md.group(2)))
        if s:
            return s
    # Prefix-stripped standard IP/CIDR/range: HOST-10.10.1.5, SVR_172.16.126.58-59
    stripped = re.sub(r'^(?:host|net|grp|group|svr|server|obj|ip|nat|vip|r|h|n)[-_]+', '', t, flags=re.I)
    if stripped != t:
        s = parse_ip_text(stripped)
        if s:
            return s
    return IPSet()


_ADDR_CELL_CACHE = {}

def parse_addr_cell(cell):
    k = cell if isinstance(cell, str) else str(cell or "")
    hit = _ADDR_CELL_CACHE.get(k)
    if hit is not None:
        cp = AddrResult()
        cp.ips = IPSet(list(hit.ips.iv))
        cp.added = IPSet(list(hit.added.iv))
        cp.marked = hit.marked
        cp.unresolved = list(hit.unresolved)
        cp.any_addr = hit.any_addr
        cp.negated = getattr(hit, 'negated', False)
        return cp
    res = _parse_addr_cell_uncached(k)
    if len(_ADDR_CELL_CACHE) < 32768:
        cp = AddrResult()
        cp.ips = IPSet(list(res.ips.iv))
        cp.added = IPSet(list(res.added.iv))
        cp.marked = res.marked
        cp.unresolved = list(res.unresolved)
        cp.any_addr = res.any_addr
        cp.negated = res.negated
        _ADDR_CELL_CACHE[k] = cp
    return res

def _parse_addr_cell_uncached(cell):
    res = AddrResult()
    marked = split_marked(cell)
    res.marked = any(m for m, _ in marked)
    full, add = [], []

    def push(marker, ipset):
        if marker == '-':
            return
        full.append(ipset)
        if marker == '+':
            add.append(ipset)

    has_pairs = any(t.endswith(':') for m, t in marked if m != '-')
    i = 0
    while i < len(marked):
        marker, t = marked[i]
        if marker == '-':
            i += 2 if t.endswith(':') else 1
            continue
        if re.match(r'^(?:!|not\s+)', t, re.I) or re.search(r'(?:\(|\[|\b)negat(?:e|ed)(?:\)|\]|:|\b)', t, re.I):
            res.negated = True
            t = re.sub(r'^(?:!\s*|not\s+|negat(?:e|ed)\s*:\s*)', '', t, flags=re.I)
            t = re.sub(r'\s*(?:\(|\[)?negat(?:e|ed)(?:\)|\])?', '', t, flags=re.I).strip()
        if t.endswith(':'):
            if i + 1 < len(marked):
                vm, vt = marked[i + 1]
                if vt.lower() == 'any':
                    res.any_addr = True
                    push(marker or vm, IPSet.any())
                else:
                    s = parse_ip_text(vt)
                    if s:
                        push(marker or vm, s)
                    else:
                        res.unresolved.append(t.rstrip(':'))
                i += 2
            else:
                res.unresolved.append(t.rstrip(':'))
                i += 1
            continue
        if t.lower() == 'any':
            res.any_addr = True
            push(marker, IPSet.any())
        elif (
            not has_pairs
            or _NAME_WITH_IP.match(t)
            or re.fullmatch(
                r'(?:' + IPV4 + r'(?:\s*/\s*(?:\d{1,2}|' + IPV4 + r')|\s*(?:-|–|—|\bto\b)\s*(?:' + IPV4 + r'|\d{1,3}))?)(?:\s*[,;]\s*' + IPV4 + r'(?:\s*/\s*(?:\d{1,2}|' + IPV4 + r')|\s*(?:-|–|—|\bto\b)\s*(?:' + IPV4 + r'|\d{1,3}))?)*',
                t, re.I
            )
        ):
            s = parse_ip_text(t) or _extract_ip_from_object_name(t)
            if s:
                push(marker, s)
            else:
                res.unresolved.append(t)
        else:
            _s_obj = _extract_ip_from_object_name(t)
            if _s_obj:
                push(marker, _s_obj)
            else:
                res.unresolved.append(t)
        i += 1
    for attr, sets in (('ips', full), ('added', add)):
        u = IPSet()
        for s in sets:
            u = u | s
        setattr(res, attr, u)
    return res


# === AlgoSec report reader ===
CHANGE_TYPES = ("added", "edited", "removed", "deleted")
TIME_FORMATS = (
    "%b %d, %Y %H:%M:%S",
    "%b %d, %Y %I:%M:%S %p",
    "%b %d, %Y %I:%M %p",
    "%b %d, %Y %H:%M",
    "%d-%b-%Y %H:%M:%S",
    "%d-%b-%Y %I:%M:%S %p",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y-%m-%dT%H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M",
    "%d-%m-%Y %H:%M:%S",
    "%d-%m-%Y %H:%M",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%Y-%m-%d",
    "%d-%m-%Y",
    "%d/%m/%Y",
)


class RawRow(object):
    __slots__ = ("row_no", "values", "section")

    def __init__(self, row_no, values, section="RULES"):
        self.row_no, self.values, self.section = row_no, values, section


class AlgoSecReport(object):
    def __init__(self, path):
        self.path = path
        self.filename = os.path.basename(path)
        self.device = device_from_filename(self.filename)
        self.period = period_from_filename(self.filename)
        self.layout = "UNKNOWN"
        self.headers = []
        self.rows = []
        self.nat_rows = []
        self.declared_total = None
        self.counts = {}
        self.checksum_ok = None
        self.warnings = []

    def col(self, header, nth=0):
        hits = [
            i
            for i, h in enumerate(self.headers)
            if h.strip().lower() == header.strip().lower()
        ]
        return hits[nth] if len(hits) > nth else None


def device_from_filename(filename):
    name = re.sub(r'\.__[0-9a-f]{6,}', '', filename)
    name = re.sub(r'\.xlsx?$', '', name, flags=re.I)
    m = re.search(r'^(.*?)[_ ]*-[_ ]*Changes[_ ]*Summary', name, re.I)
    name = m.group(1) if m else re.split(r'\s+-\s+|_-_', name)[0]
    return name.strip(' _-')


def period_from_filename(filename):
    m = re.search(
        r'([A-Z][a-z]{2})_(\d{1,2})_(\d{4})_-_([A-Z][a-z]{2})_(\d{1,'
        r'2})_(\d{4})',
        filename,
    )
    if not m:
        return None
    try:
        a = datetime.datetime.strptime(
            '%s %s %s' % m.group(1, 2, 3), '%b %d %Y'
        ).date()
        b = datetime.datetime.strptime(
            '%s %s %s' % m.group(4, 5, 6), '%b %d %Y'
        ).date()
        return (a, b)
    except ValueError:
        return None


def parse_time(text):
    if isinstance(text, datetime.datetime):
        return text
    if isinstance(text, datetime.date):
        return datetime.datetime(text.year, text.month, text.day)
    lines = after_state(text)
    t = (lines[0] if lines else clean(text)).strip()
    t = re.sub(r"\s+", " ", t)
    for f in TIME_FORMATS:
        try:
            return datetime.datetime.strptime(t, f)
        except ValueError:
            continue
    return None


def _declared_total(bk):
    if "GENERAL" not in bk.names():
        return None
    rows = bk.rows("GENERAL")
    for r in rows[:30]:
        for i, v in enumerate(r):
            if 'total number of changes' in clean(v).lower():
                for w in r[i + 1 :]:
                    m = re.search(r'\d+', clean(w))
                    if m:
                        return int(m.group(0))
    if len(rows) >= 3 and len(rows[2]) >= 2:
        m = re.search(r'\d+', clean(rows[2][1]))
        if m:
            return int(m.group(0))
    return None


def read_report(path):
    if not os.path.isfile(path):
        raise AuditError("File not found: %s" % path)
    bk = XlsxBook(path)
    try:
        rep = AlgoSecReport(path)
        names = bk.names()
        sheet = next(
            (n for n in names if n.strip().upper() == "RULES"), None
        )
        if sheet is None:
            raise AuditError(
                "%s has no RULES sheet. Sheets found: %s. Is this an"
                " AlgoSec Changes Summary report?"
                % (rep.filename, ", ".join(names))
            )
        rows = bk.rows(sheet)
        hdr = next(
            (
                i
                for i, r in enumerate(rows[:12])
                if r and clean(r[0]).strip().lower() == "change type"
            ),
            None,
        )
        if hdr is None:
            raise AuditError(
                "%s: could not find the header row (a cell A with"
                " 'Change Type') in the first 12 rows of RULES."
                % rep.filename
            )
        headers = [clean(h).strip() for h in rows[hdr]]
        while headers and not headers[-1]:
            headers.pop()
        rep.headers = headers
        hl = [h.lower() for h in headers]
        if "from zone" in hl or "tag" in hl or "hip profile" in hl:
            rep.layout = "PA"
        elif (
            "services & applications" in hl
            or "layer type" in hl
            or "install on" in hl
        ):
            rep.layout = "CP"
        nat = False
        for i in range(hdr + 1, len(rows)):
            r = rows[i]
            a = clean(r[0] if r else None).strip()
            if not a:
                if any(clean(x).strip() for x in r):
                    rep.warnings.append(
                        "row %d has data but an empty Change Type; it"
                        " was kept" % (i + 1)
                    )
                else:
                    continue
            if a.lower().startswith("nat rules"):
                nat = True
                continue
            if a.lower() == "change type":
                continue
            vals = list(r) + [None] * (len(headers) - len(r))
            if nat:
                rep.nat_rows.append(RawRow(i + 1, vals, "NAT"))
            else:
                rep.rows.append(RawRow(i + 1, vals[: len(headers)]))
        rep.declared_total = _declared_total(bk)
        objs = topo = risk = 0
        if "POLICY OBJECTS" in names:
            objs = sum(
                1
                for r in bk.rows("POLICY OBJECTS")
                if r and clean(r[0]).strip().lower() in CHANGE_TYPES
            )
        if "TOPOLOGY" in names:
            topo = sum(
                1
                for r in bk.rows("TOPOLOGY")[1:]
                if r and clean(r[0]).strip()
            )
        if "RISKS" in names:
            risk = sum(
                1
                for r in bk.rows("RISKS")[1:]
                if r and clean(r[0]).strip()
            )
        rep.counts = {
            "rules": len(rep.rows),
            "nat": len(rep.nat_rows),
            "objects": objs,
            "topology": topo,
            "risks": risk,
        }
        computed = (
            len(rep.rows) + len(rep.nat_rows) + objs + topo + risk
        )
        rep.counts["computed_total"] = computed
        if rep.declared_total is not None:
            rep.checksum_ok = computed == rep.declared_total
            if not rep.checksum_ok:
                rep.warnings.append(
                    "GENERAL says %d total changes but the sheets add"
                    " up to %d; some rows may be missing from the"
                    " download" % (rep.declared_total, computed)
                )
        log.info(
            "%s: layout=%s rules=%d nat=%d objects=%d declared=%s"
            " checksum=%s",
            rep.filename,
            rep.layout,
            len(rep.rows),
            len(rep.nat_rows),
            objs,
            rep.declared_total,
            rep.checksum_ok,
        )
        return rep
    finally:
        bk.close()


# === RFC port sheet reader ===
class RfcLine(object):
    def __init__(self):
        self.sr = self.row = None
        self.sheet = self.direction = self.justification = ""
        self.src, self.dst, self.ports = IPSet(), IPSet(), PortSet()
        self.unk_ports, self.unparsed_addr = [], []
        self.ports_assumed_proto = self.continuation = False
        self.src_text = self.dst_text = self.port_text = ""
        self.src_owners, self.dst_owners = [], []
        self.src_apps, self.dst_apps = [], []

    @property
    def bidirectional(self):
        d = self.direction.lower().strip()
        if not d or 'uni' in d:
            return False
        return bool(
            re.search(
                r'\bbi[\s\-_/]*directional|\bbidirectional|\bboth\b|\b'
                r'two[\s\-]?way|<-+>|\bbi\b',
                d,
            )
        )


class RfcSheet(object):
    def __init__(self, number, path):
        self.number, self.path = number, path
        self.filename = os.path.basename(path)
        self.sheet = self.requirement = self.change_kind = (
            self.requested_for
        ) = ""
        self.lines, self.warnings = [], []
        self.date = None


def find_rfc_number(path, regex=r'RFC[._\- ]*(\d{9})'):
    m = re.search(regex, os.path.basename(path), re.I)
    return m.group(1) if m else None


def _txt(v):
    return re.sub(r'\s+', ' ', clean(v)).strip()


def split_owners(v):
    out = []
    for part in re.split(r'[\r\n]+', clean(v)):
        t = re.sub(r'\s+', ' ', part).strip()
        if t:
            out.append(t)
    return out


def _parse_date(v):
    if isinstance(v, datetime.datetime):
        return v.date()
    if isinstance(v, datetime.date):
        return v
    t = _txt(v)
    for f in (
        "%d.%m.%Y",
        "%d/%m/%Y",
        "%d-%m-%Y",
        "%Y-%m-%d",
        "%d-%b-%Y",
        "%d %b %Y",
        "%b %d, %Y",
    ):
        try:
            return datetime.datetime.strptime(t, f).date()
        except ValueError:
            continue
    return None


_SRC_GROUP = ('source', 'src', 'source details', 'source server',
              'source server details', 'source side', 'source system',
              'source ip details', 'source details ip')
_DST_GROUP = ('destination', 'dest', 'dst', 'destination details',
              'destination server', 'destination server details',
              'destination side', 'destination system', 'target',
              'dest details', 'destination ip details')
_PT_WORDS = ('port type', 'pot type', 'pot_type', 'port_type', 'protocol',
             'proto', 'tcp udp', 'tcp/udp')


def _hnorm(v):
    """Header text, lower-case, punctuation folded to spaces."""
    t = _txt(v).lower()
    t = re.sub(r'[^a-z0-9/+&]+', ' ', t)
    return re.sub(r'\s+', ' ', t).strip()


def _is_group(t, words):
    return t in words


def _ip_col(t):
    if re.search(r'\b(owner|nat|nated|natted|name|zone|application|'
                 r'hostname|host name|vip|translated)\b', t):
        return 0
    if 'ip address' in t or 'ip addr' in t:
        return 3
    if re.search(r'\bip\b', t) or 'ip/subnet' in t:
        return 2
    if 'subnet' in t or 'network address' in t:
        return 1
    return 0


def _best(sub, lo, hi, score):
    best, bi = 0, None
    for i, t in sorted(sub.items()):
        if lo <= i < hi:
            s = score(t)
            if s > best:
                best, bi = s, i
    return bi


def _port_col(t):
    if 'type' in t or 'source port' in t or 'src port' in t:
        return 0
    if 'destination port' in t or 'dest port' in t or 'dst port' in t:
        return 3
    if re.search(r'\bports?\b', t) or 'port no' in t:
        return 2
    if t in ('service', 'services', 'service port'):
        return 1
    return 0


def _first(items, pred):
    return next((i for i, t in sorted(items) if pred(t)), None)


def _layout_dict(group_row, data_start, txt, sub, sc, dc, src_ip, dst_ip,
                 dport, mode):
    both = list(txt.items()) + list(sub.items())
    ptype = _first(txt.items(), lambda t: any(k in t for k in _PT_WORDS))
    if ptype is None:
        ptype = _first(sub.items(), lambda t: any(k in t for k in _PT_WORDS))

    def side(word, lo, hi):
        return next((i for i, t in sorted(sub.items())
                     if word in t and lo <= i < hi), None)

    big = 10 ** 6
    direction = _first(both, lambda t: t.startswith('direction')
                       or ('direction' in t and 'flow' in t))
    just = _first(both, lambda t: t.startswith('justification')
                  or t.startswith('business justification'))
    sr = _first(both, lambda t: t.startswith(('sr', 's no', 'serial', 'sl no',
                                              'sno', 'line no', 'item no')))
    return dict(
        group_row=group_row,
        data_start=data_start,
        mode=mode,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dport=dport,
        ptype=ptype,
        direction=direction,
        just=just,
        sr=sr,
        src_owner=side('owner', sc, dc),
        dst_owner=side('owner', dc, big),
        src_app=side('application', sc, dc),
        dst_app=side('application', dc, big),
    )


def _row_text(row):
    return dict(
        (i, _hnorm(v)) for i, v in enumerate(row) if v is not None and _hnorm(v)
    )


def _find_layout(rows, max_scan=60):
    """Find the Source / Destination table.

    Handles: merged group headers ("Source" spanning several columns),
    header synonyms (Src, Source Details, Dest, Target ...), sub-headers
    on 1 or 2 rows below the group row, and single-row headers such as
    "Source IP | Destination IP | Port".  `rows` should have merged cells
    filled in (XlsxBook.rows(..., expand_merges=True)).
    """
    n = min(max_scan, len(rows))
    for ri in range(n):
        txt = _row_text(rows[ri])
        src = [i for i, t in txt.items() if _is_group(t, _SRC_GROUP)]
        dst = [i for i, t in txt.items() if _is_group(t, _DST_GROUP)]
        if src and dst and min(src) < min(dst):
            sc, dc = min(src), min(dst)
            for depth in (1, 2):
                if ri + depth >= len(rows):
                    break
                sub = {}
                for k in range(1, depth + 1):
                    for i, t in _row_text(rows[ri + k]).items():
                        if t in (_SRC_GROUP + _DST_GROUP):
                            continue
                        sub[i] = (sub[i] + ' ' + t) if i in sub else t
                src_ip = _best(sub, sc, dc, _ip_col)
                dst_ip = _best(sub, dc, 10 ** 6, _ip_col)
                dport = _best(sub, dc, 10 ** 6, _port_col)
                if dport is None:
                    # port column sometimes sits under neither group
                    dport = _best(dict((i, t) for i, t in txt.items()
                                       if i >= dc), dc, 10 ** 6, _port_col)
                if src_ip is not None and dst_ip is not None and dport is not None:
                    return _layout_dict(ri, ri + depth + 1, txt, sub, sc, dc,
                                        src_ip, dst_ip, dport,
                                        "grouped-%d" % depth)
        # single-row header: "Source IP" ... "Destination IP" ... "Port"
        sip = _first(txt.items(), lambda t: (t.startswith(('source', 'src'))
                                             and _ip_col(t) >= 2))
        dip = _first(txt.items(), lambda t: (t.startswith(('destination', 'dest', 'dst', 'target'))
                                             and _ip_col(t) >= 2))
        if sip is not None and dip is not None and sip < dip:
            dport = _best(txt, dip, 10 ** 6, _port_col)
            if dport is None:
                dport = _best(txt, 0, 10 ** 6, _port_col)
            if dport is not None:
                return _layout_dict(ri, ri + 1, txt, txt, sip, dip, sip, dip,
                                    dport, "single-row")
    return None


def _col_index(ref):
    """'C' -> 2, 3 -> 2 (1-based numbers allowed), None -> None."""
    if ref is None or ref == "":
        return None
    if isinstance(ref, int):
        return ref - 1
    s = str(ref).strip().upper()
    if s.isdigit():
        return int(s) - 1
    n = 0
    for ch in s:
        if not ('A' <= ch <= 'Z'):
            raise AuditError("Template column %r is not a column letter" % ref)
        n = n * 26 + (ord(ch) - 64)
    return n - 1


def _template_layout(tpl):
    cols = tpl.get("columns") or {}
    for need in ("src_ip", "dst_ip", "port"):
        if not cols.get(need):
            raise AuditError(
                "RFC template %r needs columns.%s" % (tpl.get("name", "?"), need)
            )
    hdr = int(tpl.get("header_row", 1))
    lay = dict(
        group_row=max(hdr - 1, 0),
        data_start=int(tpl.get("data_start", hdr + 1)) - 1,
        mode="template:%s" % tpl.get("name", "unnamed"),
        src_ip=_col_index(cols["src_ip"]),
        dst_ip=_col_index(cols["dst_ip"]),
        dport=_col_index(cols["port"]),
        ptype=_col_index(cols.get("ptype")),
        direction=_col_index(cols.get("direction")),
        just=_col_index(cols.get("justification")),
        sr=_col_index(cols.get("sr")),
        src_owner=_col_index(cols.get("src_owner")),
        dst_owner=_col_index(cols.get("dst_owner")),
        src_app=_col_index(cols.get("src_app")),
        dst_app=_col_index(cols.get("dst_app")),
    )
    return lay


def _templates_for(path, rfc_cfg):
    out = []
    for tpl in (rfc_cfg or {}).get("templates") or []:
        fre = tpl.get("file_regex")
        if fre and not re.search(fre, os.path.basename(path), re.I):
            continue
        out.append(tpl)
    return out


def _first_val(r, i):
    return next(
        (
            r[j]
            for j in range(i + 1, len(r))
            if r[j] is not None and _txt(r[j])
        ),
        None,
    )


def _meta(rows, sheet, group_row):
    for r in rows[:group_row]:
        for i, t in [
            (i, _txt(v))
            for i, v in enumerate(r)
            if v is not None and _txt(v)
        ]:
            tl, val = t.lower(), _first_val(r, i)
            if val is None:
                continue
            if tl == 'date' and sheet.date is None:
                sheet.date = _parse_date(val)
            elif tl.startswith('requirement type'):
                sheet.requirement = _txt(val)
            elif tl.startswith('addition/deletion') or tl.startswith(
                'addition / deletion'
            ):
                sheet.change_kind = _txt(val)
    for r in rows:
        for i, v in enumerate(r):
            if v is not None and _txt(v).lower().startswith(
                'requested for'
            ):
                val = _first_val(r, i)
                if val is not None:
                    sheet.requested_for = _txt(val)


def _sheet_lines(rows, layout, wsname, sheet):
    def cell(r, c):
        return r[c] if c is not None and c < len(r) else None

    def sr_of(r):
        sr_val = cell(r, layout['sr'])
        if isinstance(sr_val, bool):
            return None
        if isinstance(sr_val, (int, float)):
            return int(float(sr_val))
        if isinstance(sr_val, str):
            m = re.match(r'^\s*(\d+)(?:\s*[.)+].*)?\s*$', sr_val.strip())
            if m:
                return int(m.group(1))
        return None

    start = layout['data_start']
    auto = not any(sr_of(rows[ri]) is not None for ri in range(start, len(rows)))
    if auto:
        sheet.warnings.append(
            "Sheet %r: no Sr. No. values found, rows numbered by position"
            % wsname
        )
    lines, last_sr, auto_n = [], None, 0
    for ri in range(start, len(rows)):
        r = rows[ri]
        sr_num = sr_of(r)
        src_text, dst_text = clean(cell(r, layout['src_ip'])), clean(
            cell(r, layout['dst_ip'])
        )
        port_text = clean(cell(r, layout['dport']))
        src, dst = parse_ip_text(src_text), parse_ip_text(dst_text)
        ports, unk, assumed = parse_rfc_ports(
            port_text, cell(r, layout['ptype'])
        )
        has_data = bool(src or dst or ports)
        if auto:
            if not has_data:
                continue
            auto_n += 1
            sr, cont = auto_n, False
        elif sr_num is None:
            if not has_data:
                continue
            if last_sr is None:
                sheet.warnings.append(
                    "Sheet %r row %d: has IP/port data before the first"
                    " Sr. No.; read as Sr 0" % (wsname, ri + 1)
                )
                last_sr = 0
            sr, cont = last_sr, True
        else:
            sr, cont = sr_num, False
            last_sr = sr
        _ditto = ('"', '""', 'same', 'same as above', 'above', 'ditto', 'do')
        if lines and (cont or (sr == lines[-1].sr) or src_text.strip().lower() in _ditto or dst_text.strip().lower() in _ditto or port_text.strip().lower() in _ditto or (has_data and (not src or not dst or not ports))):
            _prev = lines[-1]
            if (not src or src_text.strip().lower() in _ditto) and _prev.src:
                src, src_text = _prev.src, _prev.src_text
            if (not dst or dst_text.strip().lower() in _ditto) and _prev.dst:
                dst, dst_text = _prev.dst, _prev.dst_text
            if (not ports or port_text.strip().lower() in _ditto) and _prev.ports:
                ports, unk, assumed, port_text = _prev.ports, list(_prev.unk_ports), _prev.ports_assumed_proto, _prev.port_text
        ln = RfcLine()
        ln.sr, ln.row, ln.sheet, ln.continuation = sr, ri + 1, wsname, cont
        (
            ln.src,
            ln.dst,
            ln.ports,
            ln.unk_ports,
            ln.ports_assumed_proto,
        ) = (src, dst, ports, unk, assumed)
        ln.src_text, ln.dst_text, ln.port_text = src_text, dst_text, port_text
        ln.direction = _txt(cell(r, layout['direction']))
        ln.justification = _txt(cell(r, layout['just']))
        ln.src_owners = split_owners(cell(r, layout['src_owner']))
        ln.dst_owners = split_owners(cell(r, layout['dst_owner']))
        ln.src_apps = split_owners(cell(r, layout.get('src_app')))
        ln.dst_apps = split_owners(cell(r, layout.get('dst_app')))
        for side, text, ips in (
            ("source", src_text, src),
            ("destination", dst_text, dst),
        ):
            v6 = ipv6_tokens(text)
            if v6:
                sheet.warnings.append(
                    "Sr %s: IPv6 %s address(es) not checked: %s"
                    % (sr, side, ", ".join(v6[:5]))
                )
            if not ips:
                ln.unparsed_addr.append(
                    "%s: %r" % (side, _txt(text)[:60])
                )
        lines.append(ln)
    return lines


_SKIP_SHEETS = r'(?i)(sample|example|instruction|guideline|read ?me|\bhelp\b|legend|drop ?down)'


def read_rfc_sheet(path, number=None, regex=r'RFC[._\- ]*(\d{9})', rfc_cfg=None):
    rfc_cfg = rfc_cfg or {}
    number = number or find_rfc_number(path, regex)
    if not number:
        raise AuditError(
            "No RFC number in the file name %s (expected something like"
            " RFC_255862839.xlsx)" % os.path.basename(path)
        )
    read_all = rfc_cfg.get("read_all_sheets", True)
    skip_re = rfc_cfg.get("skip_sheet_regex", _SKIP_SHEETS)
    max_scan = int(rfc_cfg.get("header_scan_rows", 60))
    templates = _templates_for(path, rfc_cfg)
    bk = XlsxBook(path)
    found, skipped, seen_headers = [], [], []
    try:
        names = bk.visible_names()
        for name in names:
            raw = bk.rows(name)
            exp = bk.rows(name, expand_merges=True)
            lay = None
            for tpl in templates:
                sre = tpl.get("sheet")
                if sre and not re.search(sre, name, re.I):
                    continue
                lay = _template_layout(tpl)
                break
            is_skip = False
            if lay is None:
                is_skip = bool(skip_re and re.search(skip_re, name))
                lay = _find_layout(exp, max_scan)
            if lay is None:
                hdrs = [
                    _txt(v) for r in exp[:max_scan] for v in r
                    if isinstance(v, str) and _txt(v) and len(_txt(v)) < 40
                ][:12]
                if hdrs:
                    seen_headers.append("%s: %s" % (name, " | ".join(hdrs)))
                continue
            rows = raw[: lay['data_start']] + exp[lay['data_start']:]
            (skipped if is_skip else found).append((name, lay, rows))
            if found and not read_all:
                break
    finally:
        bk.close()
    if not found and skipped:
        found = skipped[:1]
    sk_names = [f[0] for f in skipped if f not in found]
    if not found:
        raise AuditError(
            "%s: could not find the Source / Destination table (a row"
            " with 'Source' and 'Destination', followed by 'Server IP"
            " Address' and 'Destination Port' headers, or one header row"
            " with 'Source IP', 'Destination IP' and 'Port'). Add an"
            " rfc.templates entry in the config to map the columns by"
            " hand.%s"
            % (
                os.path.basename(path),
                (" Header text seen: " + " || ".join(seen_headers[:2]))
                if seen_headers else "",
            )
        )
    sheet = RfcSheet(number, path)
    sheet.sheet = found[0][0]
    sheet.sheets = [f[0] for f in found]
    sheet.layouts = [(f[0], f[1]['mode']) for f in found]
    _meta(found[0][2], sheet, found[0][1]['group_row'])
    if all(f[1]['src_owner'] is None and f[1]['dst_owner'] is None for f in found):
        sheet.warnings.append(
            "No Source Owner / Dest. Server Owner column found, so"
            " Asset Owner cannot be read from this sheet."
        )
    for wsname, lay, rows in found:
        sheet.lines.extend(_sheet_lines(rows, lay, wsname, sheet))
    if sk_names:
        sheet.warnings.append(
            "Sheet(s) %s look like sample/instruction sheets and were not"
            " read (rfc.skip_sheet_regex)" % ", ".join(repr(n) for n in sk_names)
        )
    if len(found) > 1:
        sheet.warnings.append(
            "Port table read from %d sheets: %s"
            % (len(found), ", ".join(repr(f[0]) for f in found))
        )
    if not sheet.lines:
        raise AuditError(
            "%s: the Source/Destination table was found but it has no"
            " rows with IP or port data." % os.path.basename(path)
        )
    for ln in sheet.lines:
        if ln.unk_ports:
            sheet.warnings.append(
                "Sr %s: port text not understood: %s"
                % (ln.sr, ", ".join(ln.unk_ports))
            )
        if ln.unparsed_addr:
            sheet.warnings.append(
                "Sr %s: no IP address read from %s"
                % (ln.sr, "; ".join(ln.unparsed_addr))
            )
        if ln.ports_assumed_proto and ln.ports:
            sheet.warnings.append(
                "Sr %s: Port Type is blank or unclear, TCP assumed"
                % ln.sr
            )
    log.info(
        "RFC%s: %s sheets=%r lines=%d layout=%s",
        number,
        sheet.filename,
        sheet.sheets,
        len(sheet.lines),
        ",".join(m for _, m in sheet.layouts),
    )
    return sheet


def _is_rfc_excel_file(path, regex=r'RFC[._\- ]*(\d{9})'):
    bn = os.path.basename(path)
    if bn.startswith('~$') or not os.path.isfile(path):
        return False
    low = bn.lower()
    if low.endswith(('.xlsx', '.xlsm')):
        return True
    if '.' not in bn and re.search(regex, bn, re.I):
        try:
            return zipfile.is_zipfile(path)
        except OSError:
            return False
    return False


def load_rfc_folder(folder, regex=r'RFC[._\- ]*(\d{9})', rfc_cfg=None):
    if not os.path.isdir(folder):
        raise AuditError("RFC folder not found: %s" % folder)
    sheets, problems = {}, []
    candidates = []
    for n in sorted(os.listdir(folder)):
        full = os.path.join(folder, n)
        if os.path.isdir(full):
            sub_num = find_rfc_number(n, regex)
            if sub_num:
                for sn in sorted(os.listdir(full)):
                    sfull = os.path.join(full, sn)
                    if _is_rfc_excel_file(sfull, regex):
                        candidates.append((sfull, sub_num))
            continue
        if n.lower().endswith('.xls'):
            conv_p = _ensure_xlsx_if_xls(full)
            if conv_p != full or zipfile.is_zipfile(full):
                candidates.append((conv_p, None))
            else:
                problems.append(
                    (
                        n,
                        "Old .xls format could not be auto-converted (open in Excel and Save As .xlsx).",
                    )
                )
            continue
        if _is_rfc_excel_file(full, regex):
            candidates.append((full, None))
    for sh_path, fallback_num in candidates:
        n = os.path.basename(sh_path)
        try:
            sh = read_rfc_sheet(
                sh_path, number=fallback_num, regex=regex, rfc_cfg=rfc_cfg
            )
        except AuditError as e:
            problems.append((n, str(e)))
            log.warning("RFC file skipped: %s", e)
            continue
        if not hasattr(sh, "all_paths"):
            sh.all_paths = [sh_path]
        if sh.number in sheets:
            prev = sheets[sh.number]
            if not hasattr(prev, "all_paths"):
                prev.all_paths = [os.path.join(folder, prev.filename)]
            prev.all_paths.append(sh_path)
            prev.lines.extend(sh.lines)
            prev.warnings.extend(sh.warnings)
            log.info(
                "Merged %s into RFC%s (total %d line(s) across %d file(s))",
                sh.filename,
                sh.number,
                len(prev.lines),
                len(prev.all_paths),
            )
        else:
            sheets[sh.number] = sh
    return sheets, problems


# === SMAX export (offline Excel/CSV) ===
SMAX_FIELDS = ("title", "rfc_owner", "asset_owner", "application", "expiry")
SMAX_LABELS = {
    "title": "Title",
    "rfc_owner": "RFC Owner",
    "asset_owner": "Asset Owner",
    "application": "Application",
    "expiry": "Expiry",
}


class SmaxData(object):
    def __init__(self):
        self.records = {}
        self.problems = []

    def lookup(self, chain):
        for n in chain:
            if n in self.records:
                return self.records[n]
        return None


def _smax_rows(path):
    if path.lower().endswith(".csv"):
        for enc in ("utf-8-sig", "cp1252"):
            try:
                with open(path, "r", encoding=enc, newline="") as f:
                    sample = f.read(4096)
                    f.seek(0)
                    try:
                        dialect = csv.Sniffer().sniff(
                            sample, delimiters=",;\t|"
                        )
                    except csv.Error:
                        dialect = csv.excel
                    return [list(r) for r in csv.reader(f, dialect)]
            except UnicodeDecodeError:
                continue
        raise AuditError(
            "%s: cannot decode the CSV file (tried UTF-8 and"
            " Windows-1252)" % os.path.basename(path)
        )
    bk = XlsxBook(path)
    try:
        for name in bk.visible_names():
            rows = bk.rows(name)
            if rows:
                return rows
    finally:
        bk.close()
    return []


def _col_of(cells, names):
    for n in [x.strip().lower() for x in names]:
        if n in cells:
            return cells.index(n)
    return None


def read_smax_file(path, cfg, data):
    digits = int(cfg["rfc"]["number_digits"])
    al = cfg["smax"]["columns"]
    base = os.path.basename(path)
    rows = _smax_rows(path)
    if not rows:
        raise AuditError("%s is empty" % base)
    want = set(a.strip().lower() for a in al["number"])
    hi = cells = None
    for i, r in enumerate(rows[:25]):
        cl = [clean(c).strip().lower() for c in r]
        if any(c in want for c in cl):
            hi, cells = i, cl
            break
    if hi is None:
        raise AuditError(
            "%s: no header row with an RFC number column. Expected one"
            " of: %s. Add your SMAX column name to smax.columns.number"
            " in the config." % (base, ", ".join(al["number"]))
        )
    ncol = _col_of(cells, al["number"])
    fcols = dict((f, _col_of(cells, al[f])) for f in SMAX_FIELDS)
    fcols = dict((f, c) for f, c in fcols.items() if c is not None)
    missing = [SMAX_LABELS[f] for f in SMAX_FIELDS if f not in fcols]
    if missing:
        data.problems.append(
            (
                base,
                "No column found for %s. Those stay blank. Add the SMAX"
                " column name(s) to smax.columns in the config."
                % ", ".join(missing),
            )
        )
    rx = re.compile(r'(?<!\d)(\d{%d})(?!\d)' % digits)
    n = 0
    for r in rows[hi + 1 :]:
        key = rx.search(clean(r[ncol] if ncol < len(r) else None))
        if not key:
            continue
        rec = data.records.setdefault(
            key.group(1), dict((f, "") for f in SMAX_FIELDS)
        )
        for f, c in fcols.items():
            raw_val = r[c] if c < len(r) else None
            if f == "expiry" and isinstance(
                raw_val, (datetime.datetime, datetime.date)
            ):
                v = (
                    raw_val.date()
                    if isinstance(raw_val, datetime.datetime)
                    else raw_val
                )
            else:
                v = re.sub(r'\s+', ' ', clean(raw_val)).strip()
            if v and not rec[f]:
                rec[f] = v
        n += 1
    log.info("SMAX %s: %d record(s)", base, n)


def load_smax(path, cfg):
    data = SmaxData()
    if not path:
        return data
    if os.path.isdir(path):
        files = [
            os.path.join(path, f)
            for f in sorted(os.listdir(path))
            if f.lower().endswith((".xlsx", ".xlsm", ".csv"))
            and not f.startswith("~$")
        ]
    elif os.path.isfile(path):
        files = [path]
    else:
        raise AuditError("SMAX export not found: %s" % path)
    if not files:
        raise AuditError("No .xlsx or .csv file found in %s" % path)
    for p in files:
        try:
            read_smax_file(p, cfg, data)
        except AuditError as e:
            data.problems.append((os.path.basename(p), str(e)))
            log.warning("SMAX file skipped: %s", e)
    return data


# === rule model ===
DENY_WORDS = ("drop", "deny", "reset", "reject", "block")


class Rule(object):

    def __init__(self):
        self.uid = self.tab_row = self.file_row = self.name_suffix = (
            self.time
        ) = self.enabled = None
        self.tab = self.file = self.layout = self.change_type = (
            self.name
        ) = self.time_text = ""
        self.action = self.description = self.ha_note = ""
        self.origin = "primary"
        self.chain, self.desc_rfcs = [], []
        self.rfc_source = "name"
        self.src, self.dst, self.src_added, self.dst_added = (
            IPSet(),
            IPSet(),
            IPSet(),
            IPSet(),
        )
        self.src_unresolved, self.dst_unresolved = [], []
        self.ports, self.ports_added = PortSet(), PortSet()
        self.svc_tokens, self.svc_unresolved, self.svc_low = [], [], []
        self.any_service = False
        self.edited_markers = {"src": False, "dst": False, "svc": False}
        self.zones = ("", "")
        self.values = []
        self.cons = None

    @property
    def removed(self):
        return self.change_type.lower() in ("removed", "deleted")

    @property
    def edited(self):
        return self.change_type.lower() == "edited"

    @property
    def is_deny(self):
        return any(
            self.action.lower().startswith(w) for w in DENY_WORDS
        )


def _first_line(cell):
    lines = after_state(cell)
    return lines[0].strip() if lines else ""


def role_columns(headers, cfg):
    cols, low = {}, [h.strip().lower() for h in headers]
    for role, aliases in cfg["column_aliases"].items():
        for a in aliases:
            if a.strip().lower() in low:
                cols[role] = low.index(a.strip().lower())
                break
    return cols


def build_rule(
    values, cols, tab, layout, cfg, file, file_row, origin="primary"
):
    r = Rule()
    r.tab, r.layout, r.file, r.file_row, r.origin, r.values = (
        tab,
        layout,
        file,
        file_row,
        origin,
        values,
    )

    def val(role):
        c = cols.get(role)
        return values[c] if c is not None and c < len(values) else None

    r.change_type = clean(val("change_type")).strip()
    r.name = " ".join(after_state(val("name")))
    r.time_text = clean(val("time")).strip()
    r.time = parse_time(val("time"))
    digits = int(cfg["rfc"]["number_digits"])
    seen = []
    for n in re.findall(r'(?<!\d)(\d{%d})(?!\d)' % digits, r.name):
        if n not in seen:
            seen.append(n)
    r.chain = seen
    matches = list(
        re.finditer(
            r'RFC[._\- ]*(\d{%d})(?:[._\-](\d{1,2}))?(?!\d)' % digits, r.name, re.I
        )
    )
    m = matches[-1] if matches else None
    r.name_suffix = int(m.group(2)) if m and m.group(2) else None
    r.description = " ".join(after_state(val("description")))
    for n in re.findall(
        r'RFC[._\- ]*(\d{%d})(?!\d)' % digits, r.description, re.I
    ):
        if n not in r.desc_rfcs:
            r.desc_rfcs.append(n)
    if not r.chain:
        if r.desc_rfcs and cfg["rfc"].get(
            "use_description_when_name_has_none", True
        ):
            r.chain = list(r.desc_rfcs[-1:] if cfg["policy"].get("multi_rfc", "last") == "last" else r.desc_rfcs[:1])
            r.rfc_source = "description"
        else:
            r.rfc_source = None
    s, d = parse_addr_cell(val("source")), parse_addr_cell(
        val("destination")
    )
    r.src, r.dst, r.src_added, r.dst_added = (
        s.ips,
        d.ips,
        s.added,
        d.added,
    )
    r.src_unresolved, r.dst_unresolved = s.unresolved, d.unresolved
    r.negated_src, r.negated_dst = s.negated, d.negated
    for side, cell in (("source", val("source")), ("destination", val("destination"))):
        lst = r.src_unresolved if side == "source" else r.dst_unresolved
        for tok in ipv6_tokens(" ".join(after_state(cell))):
            label = "%s (IPv6 - not checked)" % tok
            lst[:] = [x for x in lst if x != tok and x.rstrip(":") != tok]
            if label not in lst:
                lst.append(label)
    r.edited_markers["src"], r.edited_markers["dst"] = (
        s.marked,
        d.marked,
    )
    svc_cell = val("service")
    toks = after_state(svc_cell)
    sv = parse_services(toks, cfg.get("named_services"))
    (
        r.ports,
        r.svc_unresolved,
        r.svc_low,
        r.any_service,
        r.svc_tokens,
    ) = (sv.ports, sv.unresolved, sv.low, sv.any_service, toks)
    r.edited_markers["svc"] = has_markers(svc_cell)
    r.ports_added = parse_services(
        added_only(svc_cell), cfg.get("named_services")
    ).ports
    r.action = _first_line(val("action")).strip()
    r.zones = (
        _first_line(val("from_zone")).lower(),
        _first_line(val("to_zone")).lower(),
    )
    en = _first_line(val("enable")).lower()
    r.enabled = (
        None
        if not en
        else en.startswith(("enable", "yes", "true", "on"))
    )
    return r


def _file_custody(path, role="Input"):
    info = {
        "role": role,
        "name": os.path.basename(path),
        "path": path,
        "sha256": "",
        "size_bytes": 0,
        "mtime": "",
    }
    try:
        st = os.stat(path)
        info["size_bytes"] = st.st_size
        info["mtime"] = datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        info["sha256"] = h.hexdigest()
    except OSError:
        pass
    return info


def _config_hash(cfg):
    raw = json.dumps(cfg, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


class AuditContext(object):

    def __init__(self, cfg):
        self.cfg = cfg
        self.report_date = datetime.date.today()
        self.run_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.operator = cfg.get("prepared_by") or default_operator()
        self.config_hash = _config_hash(cfg)
        self.reports, self.tabs, self.rules = [], [], []
        self.verdicts, self.sheets, self.tab_headers = {}, {}, {}
        (
            self.sheet_problems,
            self.rfc_results,
            self.duplicates,
            self.unexpected,
            self.warnings,
        ) = ([], [], [], [], [])
        self.smax = None
        self.owners = {}
        self.apps = {}
        self.status = ""
        self.job_history = []
        self.input_custody = []
        self.output_custody = []
        self.coverage_summary = (0, 0, [])
        self.report_windows = []
        self.rfc_quality = {"total_sheets": 0, "total_lines": 0, "issues": [], "counts": {}}

    def warn(self, msg, sev="WARN"):
        self.warnings.append((sev, msg))


# === consolidation (tabs, HA rule) ===
class ConsRow(object):
    def __init__(self, report, raw, values, origin, ha_note=""):
        (
            self.report,
            self.raw,
            self.values,
            self.origin,
            self.ha_note,
        ) = (report, raw, values, origin, ha_note)


class TabData(object):
    def __init__(self, name, layout, ha=False):
        self.name, self.layout, self.ha = name, layout, ha
        self.headers, self.rows, self.reports, self.warnings = (
            [],
            [],
            [],
            [],
        )
        self.ha_stats = {
            "mirrors_dropped": 0,
            "kept_differs": 0,
            "kept_only_partner": 0,
        }


def _norm(v):
    return tuple(x.strip() for x in clean(v).split("\n") if x.strip())


def _signature(report, raw, cols):
    sig = []
    for h in cols:
        c = report.col(h)
        sig.append(
            _norm(raw.values[c])
            if c is not None and c < len(raw.values)
            else ()
        )
    return tuple(sig)


def _safe_tab_name(base, used):
    name = re.sub(r'[\[\]:*?/\\]', '_', base)[:31] or "Report"
    n, cand = 2, name
    while cand in used:
        suffix = "_%d" % n
        cand = name[: 31 - len(suffix)] + suffix
        n += 1
    return cand


def build_tabs(reports, cfg):
    placed = dict((t["name"], []) for t in cfg["tabs"])
    unmatched = []
    for rep in reports:
        hit = None
        for t in cfg["tabs"]:
            for i, pat in enumerate(t["patterns"]):
                if pattern_matches(pat, rep.device):
                    hit = (t, i)
                    break
            if hit:
                break
        if hit:
            placed[hit[0]["name"]].append((hit[1], rep))
        else:
            unmatched.append(rep)
    tabs, used = [], set(t["name"] for t in cfg["tabs"])
    for t in cfg["tabs"]:
        items = sorted(placed[t["name"]], key=lambda x: x[0])
        if not items and not cfg.get("create_empty_tabs", True):
            continue
        td = TabData(t["name"], t["layout"], t.get("ha", False))
        tabs.append(td)
        if not items:
            continue
        primary = items[0][1]
        td.headers = list(primary.headers)
        for idx, rep in items:
            td.reports.append(rep)
            if rep.layout not in ("UNKNOWN", t["layout"]):
                td.warnings.append(
                    "%s looks like a %s report but tab %s is configured"
                    " as %s"
                    % (rep.filename, rep.layout, t["name"], t["layout"])
                )
            _add_rows(
                td,
                rep,
                primary,
                idx,
                cfg["ha_content_columns"].get(t["layout"], []),
            )
        log.info(
            "tab %s: %d rows from %d file(s) %s",
            td.name,
            len(td.rows),
            len(td.reports),
            td.ha_stats,
        )
    # one tab per unmapped *firewall* (several daily files of it share the tab)
    by_dev = collections.OrderedDict()
    for rep in unmatched:
        by_dev.setdefault((rep.device or "").strip().lower(), []).append(rep)
    for reps in by_dev.values():
        first = reps[0]
        name = _safe_tab_name(first.device, used)
        used.add(name)
        td = TabData(
            name,
            first.layout if first.layout in ("PA", "CP") else "PA",
            False,
        )
        td.headers = list(first.headers)
        for rep in reps:
            td.reports.append(rep)
            td.warnings.append(
                "No tab pattern in the config matches %s (device %r). Its"
                " rows are in tab %s so nothing is lost; add a pattern to"
                " map it." % (rep.filename, rep.device, name)
            )
            _add_rows(td, rep, first, 0, [])
        tabs.append(td)
    return tabs


def _column_map(rep, headers):
    seen, mapping = {}, {}
    for j, h in enumerate(rep.headers):
        k = h.strip().lower()
        n = seen.get(k, 0)
        seen[k] = n + 1
        pos = [
            i for i, th in enumerate(headers) if th.strip().lower() == k
        ]
        if len(pos) > n:
            mapping[j] = pos[n]
    return mapping


def _add_rows(td, rep, primary, pattern_index, content_cols):
    # An HA partner is a *different* firewall in the same tab. Several files of
    # the same firewall (e.g. one Changes report per day) are all primary rows;
    # treating day 2 as a "partner" would drop its rows as mirrors.
    is_partner = td.ha and (rep is not primary) and (
        (rep.device or "").strip().lower() != (primary.device or "").strip().lower())
    mapping = None if rep is primary else _column_map(rep, td.headers)
    if mapping is not None:
        dropped = [
            h
            for j, h in enumerate(rep.headers)
            if j not in mapping and h
        ]
        if dropped:
            td.warnings.append(
                "%s has column(s) not in the tab header: %s (their"
                " values were left out)"
                % (rep.filename, ", ".join(dropped))
            )
    primary_sigs = {}
    if is_partner:
        for pr in td.rows:
            if pr.origin == "primary":
                name = _norm(
                    pr.values[td.headers.index("Name")]
                    if "Name" in td.headers
                    else ""
                )
                primary_sigs.setdefault(name, set()).add(
                    _signature(pr.report, pr.raw, content_cols)
                )
    for raw in rep.rows:
        if mapping is None:
            values = list(raw.values)
        else:
            values = [None] * len(td.headers)
            for j, pos in mapping.items():
                if j < len(raw.values):
                    values[pos] = raw.values[j]
        origin, note = "primary", ""
        if is_partner:
            name_c = rep.col("Name")
            name = (
                _norm(raw.values[name_c]) if name_c is not None else ()
            )
            sig = _signature(rep, raw, content_cols)
            if name in primary_sigs:
                if sig in primary_sigs[name]:
                    td.ha_stats["mirrors_dropped"] += 1
                    continue
                td.ha_stats["kept_differs"] += 1
                note = (
                    "Partner firewall %s: same rule name as the primary"
                    " but content differs" % rep.device
                )
            else:
                td.ha_stats["kept_only_partner"] += 1
                note = (
                    "Partner firewall %s: rule not present on the"
                    " primary" % rep.device
                )
            origin = "secondary"
        td.rows.append(ConsRow(rep, raw, values, origin, note))


def make_rules(tabs, cfg):
    rules, uid = [], 0
    for td in tabs:
        if not td.rows:
            continue
        cols = role_columns(td.headers, cfg)
        missing = [
            r
            for r in ("name", "source", "destination", "service")
            if r not in cols
        ]
        if missing:
            raise AuditError(
                "Tab %s: could not find column(s) for %s in the headers"
                " %s. Add the header text to column_aliases in the"
                " config." % (td.name, ", ".join(missing), td.headers)
            )
        for i, cr in enumerate(td.rows):
            r = build_rule(
                cr.values,
                cols,
                td.name,
                td.layout,
                cfg,
                cr.report.filename,
                cr.raw.row_no,
                cr.origin,
            )
            r.uid, r.tab_row, r.ha_note, r.cons = (
                uid,
                i + 2,
                cr.ha_note,
                cr,
            )
            uid += 1
            rules.append(r)
    return rules


# === engine: coverage maths ===
def _segments(target_iv, line_ivs):
    pts = set()
    for a, b in target_iv:
        pts.add(a)
        pts.add(b + 1)
    for iv in line_ivs:
        for a, b in iv:
            pts.add(a)
            pts.add(b + 1)
    pts = sorted(pts)
    segs = []
    for i in range(len(pts) - 1):
        lo, hi = pts[i], pts[i + 1] - 1
        if any(a <= lo and hi <= b for a, b in target_iv):
            segs.append((lo, hi))
    return segs


def _classes(target_iv, per_line_iv):
    out = {}
    for lo, hi in _segments(target_iv, per_line_iv):
        sig = frozenset(
            i
            for i, iv in enumerate(per_line_iv)
            if any(a <= lo and hi <= b for a, b in iv)
        )
        rec = out.setdefault(sig, [0, (lo, hi)])
        rec[0] += hi - lo + 1
    return out


def uncovered_flows(src, dst, ports, lines):
    s_cls = _classes(src.iv, [l[0].iv for l in lines])
    d_cls = _classes(dst.iv, [l[1].iv for l in lines])
    p_cls = {}
    for proto, ivs in ports.d.items():
        for sig, (size, ex) in _classes(
            ivs, [l[2].d.get(proto, []) for l in lines]
        ).items():
            rec = p_cls.setdefault(sig, [0, (proto, ex)])
            rec[0] += size
    total = src.count() * dst.count() * ports.count()
    unc, example = 0, None
    for ssig, (ssz, sex) in s_cls.items():
        for dsig, (dsz, dex) in d_cls.items():
            both = ssig & dsig
            for psig, (psz, pex) in p_cls.items():
                if not (both & psig):
                    unc += ssz * dsz * psz
                    if example is None:
                        example = (sex, dex, pex)
    return unc, total, example


class Verdict(object):
    def __init__(self):
        self.status = "REVIEW"
        self.detail = self.merged_note = ""
        (
            self.rfc_used,
            self.rfc_missing,
            self.lines_used,
            self.notes,
            self.risky_ports,
        ) = ([], [], [], [], [])
        self.needed = None
        self.ex_src, self.ex_dst, self.ex_ports = (
            IPSet(),
            IPSet(),
            PortSet(),
        )
        self.unc = self.unc_total = 0
        self.risky_rule = self.shares_no_port = False
        self.override = None
        self.tool_status = None
        self.fingerprint = ""
        self.confidence = self.confidence_why = ""
        self.pir_cause = ""
        self.risk_score = 0
        self.risk_tier = "Low"
        # set by the policy layer in evaluate_rule(): why a raw YES was
        # changed (protocol_unclear, deny_deviation, multi_rfc_union ...)
        self.policy_flags = []
        self.rfc_ports = None


def fmt_lines(lines):
    by = collections.OrderedDict()
    for rfc, sr in lines:
        by.setdefault(rfc, [])
        if sr not in by[rfc]:
            by[rfc].append(sr)
    return "; ".join(
        "RFC%s Sr %s" % (r, ",".join(str(x) for x in srs))
        for r, srs in by.items()
    )


def risky(rule, cfg):
    if rule.removed or rule.is_deny:
        return []
    hits = []
    for p in cfg["risky_ports"]:
        if str(p).upper() == "ANY":
            if rule.any_service or rule.ports.is_everything():
                hits.append("ANY")
        elif rule.ports.contains(int(p)):
            hits.append(str(p))
    if rule.src.is_any():
        hits.append("SRC:ANY")
    elif rule.src.count() >= 65536:
        hits.append("SRC:LARGE(/16+)")
    if rule.dst.is_any():
        hits.append("DST:ANY")
    elif rule.dst.count() >= 65536:
        hits.append("DST:LARGE(/16+)")
    return hits


_EXPIRY_WARN = {"days": 30}


def expiry_status(exp_val, ref_date=None, warn_days=None):
    if not exp_val:
        return ""
    if str(exp_val).strip().lower() == "permanent":
        return "PERMANENT"
    d = (
        exp_val.date()
        if isinstance(exp_val, datetime.datetime)
        else (exp_val if isinstance(exp_val, datetime.date) else _parse_date(exp_val))
    )
    if d is None and isinstance(exp_val, str):
        pt = parse_time(exp_val)
        if pt is not None:
            d = pt.date()
    if d is None:
        return ""
    ref = ref_date or datetime.date.today()
    days = (d - ref).days
    if days < 0:
        return "EXPIRED"
    if warn_days is None:
        warn_days = _EXPIRY_WARN["days"]
    if days <= warn_days:
        return "EXPIRING SOON (%dd)" % days
    return "ACTIVE"


def _effective(rule, cfg):
    es = cfg["policy"]["edited_scope"]
    if es == "added_smart" and rule.edited:
        return (
            rule.src_added if rule.edited_markers["src"] else rule.src,
            rule.dst_added if rule.edited_markers["dst"] else rule.dst,
            rule.ports_added if rule.edited_markers["svc"] else rule.ports,
            True,
        )
    if es == "added" and rule.edited:
        return (
            rule.src_added if rule.edited_markers["src"] else IPSet(),
            rule.dst_added if rule.edited_markers["dst"] else IPSet(),
            (
                rule.ports_added
                if rule.edited_markers["svc"]
                else PortSet()
            ),
            True,
        )
    return rule.src, rule.dst, rule.ports, False


def _elsewhere(lines, ex_set, idx, rports):
    hit = [l for l in lines if l[idx].overlaps(ex_set)]
    if not hit:
        return " (these addresses are not in the RFC at all)"
    approved = PortSet()
    for l in hit:
        approved = approved | l[4]
    extra = rports - approved
    where = fmt_lines([(l[0], l[1]) for l in hit])
    if extra:
        return (
            " (they appear in %s, approved only for %s; the rule also"
            " opens %s to them)" % (where, approved.fmt(), extra.fmt())
        )
    return " (they appear in %s)" % where


def effective_rfcs(rule, cfg, sheets=None):
    chain = list(getattr(rule, "chain", None) or [])
    if not chain:
        return []
    mode = cfg["policy"].get("multi_rfc", "last")
    if mode == "last":
        sel = [chain[-1]]
    elif mode == "first":
        sel = [chain[0]]
    else:
        sel = chain
    if sheets is not None:
        sel = [n for n in sel if n in sheets]
    return sel


def smax_record(smax, rule, cfg):
    if not smax or not getattr(rule, "chain", None):
        return None
    mode = cfg["policy"].get("multi_rfc", "last")
    order = list(reversed(rule.chain)) if mode == "last" else list(rule.chain)
    return smax.lookup(order)


def _sheets_with_both_protocols(sheets, numbers):
    """Copy of the RFC sheets in which every line whose Port Type was blank
    (TCP assumed) also allows the same port numbers on UDP."""
    import copy as _copy
    out = dict(sheets)
    changed = False
    for n in numbers:
        sh = sheets.get(n)
        if sh is None or not any(l.ports_assumed_proto for l in sh.lines):
            continue
        nsh = _copy.copy(sh)
        nsh.lines = []
        for ln in sh.lines:
            if ln.ports_assumed_proto and ln.ports:
                nl = _copy.copy(ln)
                extra = [(p2, lo, hi) for p, lo, hi in ln.ports.items()
                         if p in ("tcp", "udp") for p2 in ("tcp", "udp")]
                nl.ports = ln.ports | PortSet(extra)
                nsh.lines.append(nl)
                changed = True
            else:
                nsh.lines.append(ln)
        out[n] = nsh
    return out if changed else None


def _with_policy(cfg, **kw):
    c = dict(cfg)
    c["policy"] = dict(cfg["policy"], **kw)
    return c


def evaluate_rule(rule, sheets, cfg):
    """PIR verdict for one rule = strict comparison + policy layer.

    The core comparison is strict (any src/dst/port/flow outside the RFC
    is YES). The policy layer then re-tests a YES against the three known
    false-positive patterns and records why it changed it:
      * deny/drop rule wider than the RFC   -> REVIEW (deny_deviation)
      * approved by another RFC in the name -> NO     (multi_rfc_fallback)
      * only differs by TCP/UDP where the RFC Port Type is blank
                                            -> REVIEW (assumed_protocol)
    """
    v = _evaluate_rule_core(rule, sheets, cfg)
    if v.status != "YES":
        return v
    pol = cfg["policy"]
    if rule.is_deny and pol.get("deny_deviation", "review") == "review" \
            and not (getattr(rule, "negated_src", False) or getattr(rule, "negated_dst", False)):
        v.status = "REVIEW"
        v.policy_flags.append("deny_deviation")
        v.detail = ("Deny/drop rule is wider than the RFC (blocks more than"
                    " requested; not an over-permission): " + v.detail)
        return v
    fb = pol.get("multi_rfc_fallback", "union")
    chain_avail = [n for n in (rule.chain or []) if n in sheets]
    if (fb != "off" and pol.get("multi_rfc", "last") != "union"
            and len(chain_avail) > 1):
        vu = _evaluate_rule_core(rule, sheets, _with_policy(cfg, multi_rfc="union"))
        if vu.status == "NO":
            used = sorted(set(n for n, _ in vu.lines_used))
            note = ("Not approved by %s alone (multi_rfc=%s) but approved"
                    " across the RFCs in the rule name: %s."
                    % ("+".join("RFC" + n for n in v.rfc_used),
                       pol.get("multi_rfc", "last"),
                       ", ".join("RFC" + n for n in used) or fmt_lines(vu.lines_used)))
            if fb == "union":
                vu.notes.insert(0, note)
                vu.policy_flags.append("multi_rfc_union")
                vu.risky_ports, vu.risky_rule = v.risky_ports, v.risky_rule
                return vu
            v.status = "REVIEW"
            v.policy_flags.append("multi_rfc_union")
            v.detail = note + " Original finding: " + v.detail
            return v
    if pol.get("assumed_protocol", "review") == "review" and v.ex_ports:
        lenient = _sheets_with_both_protocols(sheets, v.rfc_used)
        if lenient is not None:
            vl = _evaluate_rule_core(rule, lenient, cfg)
            if vl.status == "NO":
                v.status = "REVIEW"
                v.policy_flags.append("protocol_unclear")
                v.detail = (
                    "Protocol not confirmed: the rule uses %s but the RFC"
                    " line(s) have a blank Port Type (TCP was assumed)."
                    " Same port numbers are approved; confirm TCP/UDP with"
                    " the RFC owner." % v.ex_ports.fmt())
    return v


def _evaluate_rule_core(rule, sheets, cfg):
    v = Verdict()
    pol = cfg["policy"]
    v.risky_ports = risky(rule, cfg)
    v.risky_rule = bool(v.risky_ports)
    if rule.removed:
        if pol.get("removed_rules", "skip") == "skip":
            v.status, v.detail = (
                "N/A",
                (
                    "Rule was removed (policy removed_rules=skip); nothing to"
                    " compare with an RFC port sheet."
                ),
            )
            return v
        v.notes.append("Removed rule checked per policy (removed_rules=check).")
    if rule.is_deny and pol["deny_rules"] == "skip":
        v.status, v.detail = (
            "N/A",
            (
                "Deny/drop rule (policy deny_rules=skip): not compared"
                " with the RFC port sheet."
            ),
        )
        return v
    if not rule.chain:
        v.detail = "No RFC number found in the rule name" + (
            " or description." if rule.desc_rfcs == [] else "."
        )
        return v
    if rule.rfc_source == "description":
        v.notes.append(
            "RFC number taken from the rule description because the"
            " name has none."
        )
    selected = effective_rfcs(rule, cfg)
    avail = [n for n in selected if n in sheets]
    v.rfc_missing = [n for n in selected if n not in sheets]
    if not avail:
        req_rfc = selected[0]
        v.needed = req_rfc
        v.detail = "RFC sheet for RFC%s not provided." % req_rfc
        if len(rule.chain) > 1:
            others = [n for n in rule.chain if n != req_rfc]
            if others:
                v.detail += " Other RFCs in the name: %s." % ", ".join(
                    "RFC" + n for n in others
                )
        return v
    v.rfc_used = avail
    lines = []
    for n in avail:
        for ln in sheets[n].lines:
            lines.append((n, ln.sr, ln.src, ln.dst, ln.ports))
            if ln.bidirectional:
                lines.append((n, ln.sr, ln.dst, ln.src, ln.ports))
    rsrc, rdst, rports, scoped = _effective(rule, cfg)
    if scoped and not (rsrc or rdst or rports):
        v.status = "NO"
        v.detail = (
            "Edited rule: this change adds no source, destination or"
            " service (policy edited_scope=added)."
        )
        return v
    label = "RFC" + "+".join(avail)
    rows = [l for l in lines if rports.overlaps(l[4])]
    all_ports = PortSet()
    for l in lines:
        all_ports = all_ports | l[4]
    v.rfc_ports = all_ports
    if rports:
        v.ex_ports = rports - all_ports
    if rsrc and rports:
        ap = IPSet()
        for l in rows:
            ap = ap | l[2]
        v.ex_src = rsrc - ap
    if rdst and rports:
        ap = IPSet()
        for l in rows:
            ap = ap | l[3]
        v.ex_dst = rdst - ap
    rows_ip = [
        l for l in rows
        if (not rsrc or rsrc.overlaps(l[2])) and (not rdst or rdst.overlaps(l[3]))
    ]
    v.lines_used = [(l[0], l[1]) for l in (rows_ip or rows)]
    v.shares_no_port = bool(rports) and not rows
    if v.shares_no_port and lines:
        # no RFC line shares any port with the rule: "source/destination not
        # approved for these ports" is only a side effect of the port
        # mismatch, so report the port finding alone.
        v.ex_src, v.ex_dst = IPSet(), IPSet()
    rp = rports.fmt()
    problems = []
    if getattr(rule, "negated_src", False) or getattr(rule, "negated_dst", False):
        neg_sides = " & ".join(x for x, b in (("source", getattr(rule, "negated_src", False)), ("destination", getattr(rule, "negated_dst", False))) if b)
        problems.append("Negated %s detected (! / Negate): inverted rule allows all traffic EXCEPT the excluded IP/subnet, exceeding RFC scope" % neg_sides)
    if v.ex_dst:
        problems.append(
            "Destination not approved for %s in %s: %s%s"
            % (
                rp,
                label,
                v.ex_dst.fmt(6),
                _elsewhere(lines, v.ex_dst, 3, rports),
            )
        )
    if v.ex_src:
        problems.append(
            "Source not approved for %s in %s: %s%s"
            % (
                rp,
                label,
                v.ex_src.fmt(6),
                _elsewhere(lines, v.ex_src, 2, rports),
            )
        )
    if v.ex_ports:
        if rule.any_service:
            problems.append(
                "Service is ANY (every port) but %s approves only %s"
                % (label, all_ports.fmt())
            )
        else:
            problems.append(
                "Port(s) not requested in %s: %s"
                % (label, v.ex_ports.fmt())
            )
    unresolved = []
    if rule.svc_unresolved:
        unresolved.append(
            "service name(s) not resolvable to ports: "
            + ", ".join(rule.svc_unresolved)
        )
    if rule.src_unresolved:
        unresolved.append(
            "source object(s) without an address: "
            + ", ".join(rule.src_unresolved)
        )
    if rule.dst_unresolved:
        unresolved.append(
            "destination object(s) without an address: "
            + ", ".join(rule.dst_unresolved)
        )
    if not rports and not scoped:
        unresolved.append(
            "no port could be read from the service column"
        )
    if not rsrc and not scoped:
        unresolved.append("no source address could be read")
    if not rdst and not scoped:
        unresolved.append("no destination address could be read")
    srs = fmt_lines(v.lines_used)
    if not problems and rsrc and rdst and rports and lines:
        if pol.get("combined_row_grouping", "enabled") == "strict":
            single_ok = any(
                not (rsrc - l[2]) and not (rdst - l[3]) and not (rports - l[4])
                for l in lines
            )
            if not single_ok:
                problems.append(
                    "Combined-row grouping is strict: no single RFC line approves the full source, destination and port set together"
                )
        else:
            unc, total, ex = uncovered_flows(
                rsrc, rdst, rports, [(l[2], l[3], l[4]) for l in lines]
            )
            v.unc, v.unc_total = unc, total
            if unc:
                (slo, shi), (dlo, dhi), (proto, (plo, phi)) = ex
                v.merged_note = (
                    "Broader than the RFC lines: %d of %d"
                    " source/destination/port flows are not approved"
                    " together by any single line, e.g. %s/%d from %s"
                    " to %s."
                    % (unc, total, proto, plo, i2ip(slo), i2ip(dlo))
                )
                if pol["merged_rule"] == "yes":
                    problems.append(v.merged_note)
    if (
        problems
        and not scoped
        and rule.edited
        and pol.get("edited_scope", "auto") == "auto"
        and any(rule.edited_markers.values())
    ):
        _c_added = _with_policy(cfg, edited_scope="added_smart")
        _v_add = _evaluate_rule_core(rule, sheets, _c_added)
        if _v_add.status == "NO":
            _v_add.notes.append("Edited rule: newly added (+) scope matches RFC (pre-existing entries excluded).")
            return _v_add
    if problems:
        v.status = "YES"
        v.detail = "; ".join(problems) + (
            ". RFC lines sharing these ports: %s." % srs if srs else "."
        )
        if unresolved:
            v.notes.append(
                "Also not checked: " + "; ".join(unresolved) + "."
            )
    elif unresolved:
        v.detail = (
            "Cannot fully verify: "
            + "; ".join(unresolved)
            + ". What could be read matches %s (%s)." % (label, srs)
        )
    else:
        v.status = "NO"
        v.detail = "Source, destination and ports match %s." % srs
        if len(set(v.lines_used)) >= 2:
            v.notes.append("Combined %d RFC lines into 1 rule (%s)." % (len(set(v.lines_used)), srs))
    if rule.svc_low:
        v.notes.append(
            "Ports for service name(s) %s were read from the object"
            " name (low confidence)." % ", ".join(rule.svc_low)
        )
    for n in avail:
        bad = [
            ln
            for ln in sheets[n].lines
            if ln.unk_ports or not ln.src or not ln.dst or not ln.ports
        ]
        if bad:
            v.notes.append(
                "RFC%s has line(s) the tool could not fully read (Sr"
                " %s); see Checks sheet."
                % (n, ",".join(str(b.sr) for b in bad))
            )
    if v.rfc_missing:
        v.notes.append(
            "RFC sheet not provided for %s in the rule name; only %s"
            " was used."
            % (
                ", ".join("RFC" + n for n in v.rfc_missing),
                ", ".join("RFC" + n for n in avail),
            )
        )
    if rule.enabled is False:
        v.notes.append("Rule is disabled.")
    if rule.is_deny:
        v.notes.append(
            "Rule action is %s; an RFC port sheet normally describes"
            " permitted traffic." % rule.action
        )
    return v


# === engine: RFC level ===
class LineCoverage(object):
    def __init__(self, rfc, line):
        self.rfc, self.line = rfc, line
        self.status, self.detail = "Not found", ""
        self.rules = []


class RfcResult(object):
    def __init__(self, sheet):
        self.sheet, self.number = sheet, sheet.number
        self.rules, self.coverage, self.notes = [], [], []
        self.impl, self.pir = "Not Implemented", "PIR Pending"
        self.counts = collections.Counter()


def _union(sets):
    out = IPSet()
    for s in sets:
        out = out | s
    return out


def line_coverage(rfc, ln, rules):
    cov = LineCoverage(rfc, ln)
    variants = [(ln.src, ln.dst)] + (
        [(ln.dst, ln.src)] if ln.bidirectional else []
    )
    hit = [
        r
        for r in rules
        if not (r.removed or r.is_deny or getattr(r, 'negated_src', False) or getattr(r, 'negated_dst', False))
        and any(
            r.src.overlaps(s) and r.dst.overlaps(d) for s, d in variants
        )
        and r.ports.overlaps(ln.ports)
    ]
    cov.rules = hit
    if not hit:
        cov.detail = (
            "No rule in the reports carrying this RFC overlaps this"
            " line."
        )
        return cov
    active_hit = [r for r in hit if r.enabled is not False]
    eval_set = active_hit or hit
    ms, md = ln.src - _union(r.src for r in eval_set), ln.dst - _union(
        r.dst for r in eval_set
    )
    mp = ln.ports
    for r in eval_set:
        mp = mp - r.ports
    parts = []
    if ms:
        parts.append("source not implemented: " + ms.fmt(5))
    if md:
        parts.append("destination not implemented: " + md.fmt(5))
    if mp:
        parts.append("port not implemented: " + mp.fmt())
    if not parts and ln.src and ln.dst and ln.ports:
        flow_lines = [(r.src, r.dst, r.ports) for r in eval_set]
        if ln.bidirectional:
            flow_lines += [(r.dst, r.src, r.ports) for r in eval_set]
        unc, total, ex = uncovered_flows(ln.src, ln.dst, ln.ports, flow_lines)
        if unc:
            (slo, _shi), (dlo, _dhi), (proto, (plo, _phi)) = ex
            parts.append(
                "%d of %d flow combination(s) not implemented together (e.g. %s/%d from %s to %s)"
                % (unc, total, proto, plo, i2ip(slo), i2ip(dlo))
            )
    if parts:
        cov.status, cov.detail = "Partially covered", "; ".join(parts)
    elif not active_hit:
        cov.status = "Partially covered"
        cov.detail = "Matching rule(s) are disabled."
    else:
        cov.status = "Covered"
        single_covers = any(
            (not (ln.src - r.src) and not (ln.dst - r.dst) and not (ln.ports - r.ports))
            or (ln.bidirectional and not (ln.dst - r.src) and not (ln.src - r.dst) and not (ln.ports - r.ports))
            for r in active_hit
        )
        cov.split_rules = (not single_covers) and len(active_hit) >= 2
        if cov.split_rules:
            cov.detail = (
                "Every flow of this line is implemented across %d split rules (%s)."
                % (len(active_hit), ", ".join((r.tab + ":" + r.name) for r in active_hit[:4]))
            )
        else:
            cov.detail = (
                "Every source, destination and port flow combination of this line"
                " is implemented."
            )
        if any(r.enabled is False for r in hit):
            cov.detail += " (note: an additional matching rule is disabled)"
    return cov


def run_pir_test_case(rule_name, change_type, action, src_txt, dst_txt, svc_txt, rfc_lines_spec, cfg):
    r = Rule()
    r.tab = "TEST"
    r.layout = "PA"
    r.name = (rule_name or "").strip()
    r.change_type = (change_type or "Added").strip()
    r.action = (action or "Allow").strip()
    r.enabled = True
    digits = int(cfg["rfc"]["number_digits"])
    r.chain = []
    for n in re.findall(r"(?<!\d)(\d{%d})(?!\d)" % digits, r.name):
        if n not in r.chain:
            r.chain.append(n)
    ar_s = parse_addr_cell(src_txt or "")
    ar_d = parse_addr_cell(dst_txt or "")
    r.src, r.src_added, r.src_unresolved = ar_s.ips, ar_s.added, ar_s.unresolved
    r.dst, r.dst_added, r.dst_unresolved = ar_d.ips, ar_d.added, ar_d.unresolved
    r.edited_markers["src"], r.edited_markers["dst"], r.edited_markers["svc"] = ar_s.marked, ar_d.marked, has_markers(svc_txt or "")
    r.negated_src, r.negated_dst = ar_s.negated, ar_d.negated
    r.any_src, r.any_dst = ar_s.any_addr, ar_d.any_addr
    toks = [("tcp/" + t if t.isdigit() else t) for t in (x.strip() for x in re.split(r"[,\n]+", svc_txt or "") if x.strip())]
    sv = parse_services(toks, cfg.get("named_services"))
    r.ports, r.ports_added, r.any_service, r.svc_tokens, r.svc_unresolved, r.svc_low = sv.ports, sv.ports, sv.any_service, toks, sv.unresolved, sv.low
    sheets = {}
    for idx, (rfc_no, sr_no, l_src, l_dst, l_port) in enumerate(rfc_lines_spec, 1):
        num_m = re.findall(r"(?<!\d)(\d{%d})(?!\d)" % digits, str(rfc_no or ""))
        num = num_m[0] if num_m else re.sub(r"\D", "", str(rfc_no or ""))
        if not num:
            continue
        sh = sheets.get(num)
        if sh is None:
            sh = RfcSheet(num, "Tester")
            sheets[num] = sh
        ln = RfcLine()
        ln.sr = sr_no or idx
        ln.src = parse_ip_text(l_src or "")
        ln.dst = parse_ip_text(l_dst or "")
        ln.ports, ln.unk_ports, _ = parse_rfc_ports(l_port or "")
        sh.lines.append(ln)
    v = evaluate_rule(r, sheets, cfg)
    return v, r


def evaluate_rfcs(sheets, rules, verdicts):
    results = []
    for number in sorted(sheets):
        sh = sheets[number]
        res = RfcResult(sh)
        res.rules = [r for r in rules if number in r.chain]
        carrying = [r for r in res.rules if not r.removed]
        res.coverage = [
            line_coverage(number, ln, carrying) for ln in sh.lines
        ]
        for cov in res.coverage:
            if getattr(cov, "split_rules", False):
                note_s = "Part of %d-rule split across zones/firewalls covering RFC%s Sr %s." % (
                    len(cov.rules), number, cov.line.sr
                )
                for cr in cov.rules:
                    if note_s not in verdicts[cr.uid].notes:
                        verdicts[cr.uid].notes.append(note_s)
        for r in res.rules:
            res.counts[verdicts[r.uid].status] += 1
        covered = sum(1 for c in res.coverage if c.status == "Covered")
        found = sum(1 for c in res.coverage if c.status != "Not found")
        if not carrying:
            res.impl = "Not Implemented"
            res.notes.append(
                "No rule in the reports provided carries RFC%s."
                % number
            )
        elif res.counts["YES"]:
            res.impl = "Incorrectly Implemented"
        elif res.counts["REVIEW"]:
            res.impl = "Unable to Verify"
        elif covered == len(res.coverage):
            res.impl = "Correctly Implemented"
        elif found == 0:
            res.impl = "Not Implemented"
        else:
            res.impl = "Partially Implemented"
        usable = [
            r
            for r in carrying
            if not r.is_deny and r.enabled is not False
        ]
        if res.impl == "Incorrectly Implemented":
            res.pir = "PIR Deviation Found"
        elif carrying and not usable:
            res.pir = "PIR Failed"
            res.notes.append(
                "Every rule carrying this RFC is disabled or a deny"
                " rule."
            )
        elif res.impl == "Correctly Implemented":
            res.pir = "PIR Verified"
        if sh.change_kind and 'delet' in sh.change_kind.lower():
            res.notes.append(
                "RFC asks for a Deletion; coverage by added rules is"
                " not the right test for it."
            )
        results.append(res)
    return results


def find_duplicates(rules):
    groups = collections.OrderedDict()
    for r in rules:
        if r.removed or not (r.src and r.dst and r.ports):
            continue
        key = (
            r.tab,
            tuple(r.src.iv),
            tuple(r.dst.iv),
            tuple(r.ports.items()),
            r.action.lower(),
            r.zones,
        )
        groups.setdefault(key, []).append(r)
    return [g for g in groups.values() if len(g) > 1]


def find_unexpected(rules, verdicts):
    out = []
    for r in rules:
        v = verdicts[r.uid]
        if not r.chain:
            out.append(
                (
                    r,
                    "No RFC number",
                    (
                        "The rule name and description carry no RFC"
                        " number, so the change cannot be traced to an"
                        " approved request."
                    ),
                )
            )
        elif v.status == "YES" and v.shares_no_port:
            out.append(
                (
                    r,
                    "Not in the RFC",
                    (
                        "No line of the RFC port sheet shares a port"
                        " with this rule."
                    ),
                )
            )
    return out


# === Asset Owner (from the RFC port sheets) ===
OWNER_TITLES = ("mr", "mrs", "ms", "miss", "dr", "shri", "smt")


# === reviewer overrides, confidence and explanation ===
# A reviewer can correct a tool verdict (false positive / false
# negative). Overrides live in a JSON file next to the tool and are
# keyed by a fingerprint of the rule content, so:
#   * the same rule in tomorrow's report is cleared automatically;
#   * if the rule changes (IPs, ports, action ...) the override no
#     longer applies and the rule is checked again.
# The tool verdict is never hidden: reports show both the tool verdict
# and the final (reviewed) verdict.
OVERRIDES_FILE = "fwaudit_overrides.json"
OVERRIDE_REASONS = (
    "Approved in another RFC",
    "RFC sheet not read correctly",
    "Object / group resolved manually",
    "Service name resolved manually",
    "Port type (TCP/UDP) confirmed",
    "Combined RFC lines approve it",
    "HA / mirror rule",
    "Accepted risk (exception)",
    "Rule change verified with RFC owner",
    "Tool verdict wrong - other",
    "Confirmed issue (false negative)",
)
OVERRIDE_STATES = ("proposed", "approved", "rejected", "revoked")
FINAL_STATUSES = ("YES", "NO", "REVIEW", "N/A")


def _canon(obj):
    if isinstance(obj, IPSet):
        return [list(x) for x in obj.iv]
    if isinstance(obj, PortSet):
        return dict((k, [list(x) for x in v]) for k, v in sorted(obj.d.items()))
    return obj


def rule_fingerprint(rule):
    """Stable hash of what the rule does (not of its row number)."""
    body = [
        rule.tab,
        rule.name.strip().lower(),
        rule.change_type.strip().lower(),
        rule.action.strip().lower(),
        _canon(rule.src),
        _canon(rule.dst),
        _canon(rule.ports),
        bool(rule.any_service),
        sorted(rule.src_unresolved),
        sorted(rule.dst_unresolved),
        sorted(rule.svc_unresolved),
        list(rule.chain),
    ]
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def load_overrides(path):
    if not path or not os.path.isfile(path):
        return {"version": 1, "overrides": []}
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
    except ValueError as e:
        raise AuditError("Overrides file %s is not valid JSON: %s" % (path, e))
    if isinstance(d, list):
        d = {"version": 1, "overrides": d}
    if not isinstance(d, dict) or not isinstance(d.get("overrides"), list):
        raise AuditError("Overrides file %s has no 'overrides' list" % path)
    return d


def save_overrides(data, path):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)
    return data


def override_record(tab, rule_name, change_type, fingerprint, final_status,
                    reason, comment, by, state="proposed", expires=""):
    if final_status not in FINAL_STATUSES:
        raise AuditError("final status must be one of %s" % (FINAL_STATUSES,))
    if not (reason or "").strip():
        raise AuditError("An override needs a reason.")
    if state not in OVERRIDE_STATES:
        raise AuditError("override state must be one of %s" % (OVERRIDE_STATES,))
    if (expires or "").strip() and _parse_date(expires.strip()) is None:
        raise AuditError("Expiry date %r is not a date (use DD-MM-YYYY)" % expires)
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return {
        "id": hashlib.sha256(
            ("%s|%s|%s" % (fingerprint, now, os.urandom(8).hex())).encode()
        ).hexdigest()[:12],
        "tab": tab,
        "rule": rule_name,
        "change_type": change_type,
        "fingerprint": fingerprint,
        "final_status": final_status,
        "reason": reason.strip(),
        "comment": (comment or "").strip(),
        "by": by or "",
        "at": now,
        "state": state,
        "approved_by": by if state == "approved" else "",
        "approved_at": now if state == "approved" else "",
        "expires": (expires or "").strip(),
    }


def new_override(rule, final_status, reason, comment, by, state="proposed",
                 expires=""):
    return override_record(rule.tab, rule.name, rule.change_type,
                           rule_fingerprint(rule), final_status, reason,
                           comment, by, state, expires)


def _ov_expired(ov, ref):
    e = (ov.get("expires") or "").strip()
    if not e:
        return False
    d = _parse_date(e)
    return d is not None and d < ref


def apply_overrides(ctx, data, require_approval=True):
    """Set the final verdict from approved overrides. Keeps the tool
    verdict in v.tool_status. Returns stats used by reports."""
    stats = {"applied": [], "stale": [], "expired": [], "pending": [],
             "unused": []}
    by_fp = {}
    by_name = {}
    for ov in data.get("overrides", []):
        st = ov.get("state", "proposed")
        if st in ("rejected", "revoked"):
            continue
        by_fp.setdefault(ov.get("fingerprint"), []).append(ov)
        by_name.setdefault((ov.get("tab"), (ov.get("rule") or "").strip().lower()), []).append(ov)
    used = set()
    for r in ctx.rules:
        v = ctx.verdicts[r.uid]
        v.tool_status = v.status
        fp = rule_fingerprint(r)
        v.fingerprint = fp
        cands = sorted(by_fp.get(fp, []), key=lambda o: o.get("at", ""), reverse=True)
        chosen = None
        for ov in cands:
            if _ov_expired(ov, ctx.report_date):
                stats["expired"].append((r, ov))
                used.add(ov.get("id"))
                continue
            if ov.get("state") == "approved" or not require_approval:
                chosen = ov
                break
            stats["pending"].append((r, ov))
            used.add(ov.get("id"))
        if chosen is not None:
            used.add(chosen.get("id"))
            v.override = chosen
            v.status = chosen["final_status"]
            stats["applied"].append((r, chosen))
            v.notes.append(
                "Reviewer override: tool verdict %s -> %s (%s; by %s%s)."
                % (v.tool_status, v.status, chosen.get("reason", ""),
                   chosen.get("by", ""),
                   (", approved by %s" % chosen["approved_by"])
                   if chosen.get("approved_by") and chosen.get("approved_by") != chosen.get("by") else "")
            )
        elif not cands:
            old = by_name.get((r.tab, r.name.strip().lower()), [])
            old = [o for o in old if o.get("fingerprint") != fp
                   and o.get("state") == "approved"]
            if old:
                stats["stale"].append((r, old[0]))
                used.add(old[0].get("id"))
                v.notes.append(
                    "An earlier reviewer override (%s) no longer applies:"
                    " the rule content changed, so it was checked again."
                    % old[0].get("reason", "")
                )
    for ov in data.get("overrides", []):
        if ov.get("id") not in used and ov.get("state") in ("approved", "proposed"):
            stats["unused"].append(ov)
    return stats


def compute_confidence(rule, v, sheets):
    """High / Medium / Low with the reasons, so a reader knows how far
    to trust the verdict without opening the files."""
    low, med = [], []
    if v.status == "N/A" and not getattr(v, "override", None):
        return "N/A", "Not compared (policy)."
    if not rule.chain:
        low.append("no RFC number in the rule name/description")
    if v.rfc_missing:
        low.append("RFC sheet missing: " + ", ".join("RFC" + n for n in v.rfc_missing))
    if rule.src_unresolved or rule.dst_unresolved:
        low.append("address object(s) without an IP")
    if rule.svc_unresolved:
        low.append("service name(s) not resolved")
    if (v.tool_status or v.status) == "REVIEW":
        low.append("tool could not fully verify")
    if rule.svc_low:
        med.append("port read from service name")
    if rule.rfc_source == "description":
        med.append("RFC number taken from description")
    if len(rule.chain) > 1:
        med.append("rule name has %d RFC numbers" % len(rule.chain))
    if v.merged_note:
        med.append("rule wider than any single RFC line")
    used = set(n for n, _ in v.lines_used)
    for n in used:
        sh = sheets.get(n)
        if sh is None:
            continue
        for ln in sh.lines:
            if ln.ports_assumed_proto and ln.ports:
                med.append("RFC%s Port Type blank, TCP assumed" % n)
                break
        if any("rows numbered by position" in w or "before the first" in w
               for w in sh.warnings):
            med.append("RFC%s rows had no Sr. No." % n)
    if low:
        return "Low", "; ".join(low + med)
    if med:
        return "Medium", "; ".join(med)
    return "High", "All addresses, ports and RFC lines were read exactly."


def explain_verdict(rule, v):
    """Step-by-step checks behind a verdict: (step, result, detail)."""
    out = []
    ok, bad, na = "PASS", "FAIL", "INFO"
    out.append(("RFC number in rule", ok if rule.chain else bad,
                ", ".join("RFC" + n for n in rule.chain) or "none found"
                + (" (from description)" if rule.rfc_source == "description" else "")))
    if rule.chain:
        out.append(("RFC port sheet available",
                    ok if v.rfc_used and not v.rfc_missing else bad,
                    ("used " + ", ".join("RFC" + n for n in v.rfc_used)) if v.rfc_used else
                    ("missing " + ", ".join("RFC" + n for n in v.rfc_missing))))
    if v.status == "N/A" and not getattr(v, "override", None):
        out.append(("Comparison", na, v.detail))
        return out
    unres = list(rule.src_unresolved) + list(rule.dst_unresolved)
    out.append(("Addresses readable", bad if unres else ok,
                ("not read: " + ", ".join(unres[:6])) if unres else "all objects have IPs"))
    out.append(("Services readable", bad if rule.svc_unresolved else ok,
                ("not read: " + ", ".join(rule.svc_unresolved[:6])) if rule.svc_unresolved
                else (rule.ports.fmt() or ("ANY" if rule.any_service else "-"))))
    if v.rfc_used:
        pf = rule.ports.fmt() or "these ports"
        out.append(("Ports requested in RFC", bad if v.ex_ports else ok,
                    ("not in any RFC line: " + v.ex_ports.fmt()) if v.ex_ports else pf))
        out.append(("Source approved for these ports", bad if v.ex_src else ok,
                    ("%s not approved with %s" % (v.ex_src.fmt(), pf)) if v.ex_src else rule.src.summary(4)))
        out.append(("Destination approved for these ports", bad if v.ex_dst else ok,
                    ("%s not approved with %s" % (v.ex_dst.fmt(), pf)) if v.ex_dst else rule.dst.summary(4)))
        if v.unc_total:
            out.append(("Same RFC line approves src+dst+port", bad if v.unc else ok,
                        v.merged_note or "every flow approved by one line"))
        out.append(("RFC lines matched", na, fmt_lines(v.lines_used) or "-"))
    if v.risky_ports:
        out.append(("Risk check", na, "risky: " + ", ".join(v.risky_ports)))
    tool = v.tool_status or v.status
    out.append(("Tool verdict", na, "PIR ISSUE = %s" % tool))
    ov = getattr(v, "override", None)
    if ov:
        out.append(("Reviewer override", na, "%s -> %s: %s%s" % (
            tool, v.status, ov.get("reason", ""),
            (" - " + ov["comment"]) if ov.get("comment") else "")))
    return out




def compute_rule_risk_score(r, v, smax_rec=None, report_date=None):
    """Score a firewall rule 0-100 by exposure, broadness, risky ports, PIR status, and expiry."""
    if getattr(r, "removed", False) or getattr(r, "is_deny", False):
        return 0, "Low"
    sc = 0
    if getattr(r, "any_src", False):
        sc += 20
    if getattr(r, "any_dst", False):
        sc += 20
    if getattr(r, "any_service", False):
        sc += 20
    rp = " ".join(getattr(v, "risky_ports", []) or [])
    if "LARGE" in rp:
        sc += 15
    if any(k in rp for k in ("22", "23", "3389", "445", "1433", "3306", "ANY")):
        sc += 20
    if getattr(v, "status", "") == "YES":
        sc += 15
    elif getattr(v, "status", "") == "REVIEW":
        sc += 5
    if smax_rec is not None and report_date is not None:
        if expiry_status(smax_rec.get("expiry"), report_date) == "EXPIRED":
            sc += 15
    if not (getattr(r, "description", "") or "").strip():
        sc += 5
    if getattr(r, "enabled", True) is False:
        sc -= 15
    sc = max(0, min(100, sc))
    tier = "Critical" if sc >= 75 else ("High" if sc >= 50 else ("Medium" if sc >= 25 else "Low"))
    return sc, tier


def build_app_owner_matrix(ctx):
    """Aggregate rules by Application, Asset Owner, and Firewall Tab."""
    grp = {}
    for r in ctx.rules:
        v = ctx.verdicts[r.uid]
        _raw_app = ctx.apps.get(r.uid, "")
        app = ((_raw_app[0] if isinstance(_raw_app, (tuple, list)) and _raw_app else _raw_app) or "").strip() or "(Unmapped App)"
        own = (ctx.owners.get(r.uid, ("", ""))[0] or "").strip() or "(Unmapped Owner)"
        k = (app, own, r.tab)
        st = grp.setdefault(k, {"app": app, "owner": own, "tab": r.tab, "rules": 0, "max_risk": 0, "yes": 0, "expired": 0})
        st["rules"] += 1
        st["max_risk"] = max(st["max_risk"], getattr(v, "risk_score", 0))
        if v.status == "YES":
            st["yes"] += 1
        rec = smax_record(ctx.smax, r, ctx.cfg)
        if rec is not None and expiry_status(rec.get("expiry"), ctx.report_date) == "EXPIRED":
            st["expired"] += 1
    return sorted(grp.values(), key=lambda x: (-x["max_risk"], -x["yes"], x["app"], x["tab"]))


def save_audit_sqlite(ctx, db_path=None):
    """Persist run summary and rule-level snapshots to offline SQLite history database."""
    path = db_path or os.path.join(tool_dir(), "fwaudit_history.db")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    s = collections.Counter(ctx.verdicts[r.uid].status for r in ctx.rules)
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS audit_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_time TEXT, report_date TEXT, operator TEXT, status TEXT,
                total_rules INTEGER, pir_yes INTEGER, pir_no INTEGER, pir_review INTEGER,
                config_hash TEXT
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS rule_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER, tab TEXT, rule_name TEXT, rfcs TEXT,
                status TEXT, pir_cause TEXT, risk_score INTEGER, risk_tier TEXT,
                owner TEXT, app TEXT, detail TEXT
            )"""
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_rs_name ON rule_snapshots(rule_name)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_rs_run ON rule_snapshots(run_id)")
        cur = conn.execute(
            "INSERT INTO audit_runs (run_time, report_date, operator, status, total_rules, pir_yes, pir_no, pir_review, config_hash) VALUES (?,?,?,?,?,?,?,?,?)",
            (ctx.run_time, str(ctx.report_date), ctx.operator, ctx.status, len(ctx.rules), s["YES"], s["NO"], s["REVIEW"], ctx.config_hash),
        )
        run_id = cur.lastrowid
        rows = []
        for r in ctx.rules:
            v = ctx.verdicts[r.uid]
            rows.append((
                run_id, r.tab, r.name, ", ".join("RFC" + n for n in r.chain),
                v.status, v.pir_cause or classify_pir_cause(v, r),
                int(getattr(v, "risk_score", 0)), getattr(v, "risk_tier", "Low"),
                ctx.owners.get(r.uid, ("", ""))[0], (lambda _a: _a[0] if isinstance(_a, (tuple, list)) and _a else (_a or ""))(ctx.apps.get(r.uid, "")),
                (v.detail or "")[:240],
            ))
        conn.executemany(
            "INSERT INTO rule_snapshots (run_id, tab, rule_name, rfcs, status, pir_cause, risk_score, risk_tier, owner, app, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()
    return path


def query_sqlite_history(db_path=None, search="", limit=150):
    """Fast search across historical rule snapshots stored in fwaudit_history.db."""
    path = db_path or os.path.join(tool_dir(), "fwaudit_history.db")
    if not os.path.isfile(path):
        return []
    conn = sqlite3.connect(path)
    try:
        q = (search or "").strip()
        if q:
            pat = "%" + q + "%"
            cur = conn.execute(
                """SELECT ar.run_time, rs.tab, rs.rule_name, rs.rfcs, rs.status, rs.pir_cause, rs.risk_score, rs.owner, rs.app
                   FROM rule_snapshots rs JOIN audit_runs ar ON rs.run_id = ar.id
                   WHERE rs.rule_name LIKE ? OR rs.tab LIKE ? OR rs.rfcs LIKE ? OR rs.pir_cause LIKE ? OR rs.owner LIKE ? OR rs.app LIKE ? OR rs.status LIKE ?
                   ORDER BY rs.id DESC LIMIT ?""",
                (pat, pat, pat, pat, pat, pat, pat, int(limit)),
            )
        else:
            cur = conn.execute(
                """SELECT ar.run_time, rs.tab, rs.rule_name, rs.rfcs, rs.status, rs.pir_cause, rs.risk_score, rs.owner, rs.app
                   FROM rule_snapshots rs JOIN audit_runs ar ON rs.run_id = ar.id
                   ORDER BY rs.id DESC LIMIT ?""",
                (int(limit),),
            )
        return cur.fetchall()
    finally:
        conn.close()





def _ensure_syslog_table(conn):
    conn.execute(
        """CREATE TABLE IF NOT EXISTS system_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT, user_name TEXT, role TEXT,
            category TEXT, action TEXT, outcome TEXT, detail TEXT
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_sl_out ON system_logs(outcome)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_sl_cat ON system_logs(category)")


_SECRET_TEXT_RX = [
    (re.compile(r"(?i)\b(authorization|proxy-authorization)\s*[:=]\s*(basic|bearer|digest|negotiate|ntlm)?\s*[^\s,;]+"), r"\1: ***"),
    (re.compile(r"(?i)\b(basic|bearer|digest)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 ***"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "***"),
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]*@"), r"\1***@"),
    (re.compile(r"(?i)\b(phpsessid|jsessionid|sessionid|session_id|session|sid|token|access_token|refresh_token|api[_-]?key|apikey|"
                r"secret|password|passwd|pwd|pass|cookie|set-cookie|csrf[_-]?token|x-auth-token)\b(\s*[=:]\s*|\"\s*:\s*\")[^\s;&,\"']+"), r"\1=***"),
    (re.compile(r"(?i)\b(user(name)?|login|uid|account)\s*[=:]\s*([^\s;&,\"']+)(?=[\s;&,\"']+(password|passwd|pwd|pass)\b)"), r"\1=***"),
    (re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9])"), "***"),
]


def redact_event_text(text):
    """Credentials, session values, tokens and query-string values removed before text is persisted or shown."""
    t = str(text or "")
    t = re.sub(r"(?i)(\bhttps?://[^\s\"'<>?]+)\?([^\s\"'<>]*)",
               lambda m: m.group(1) + "?" + re.sub(r"([^&=]+)=[^&]*", r"\1=***", m.group(2)), t)
    for rx, rep in _SECRET_TEXT_RX:
        t = rx.sub(rep, t)
    return t


def record_system_event(user_name, role, category, action, outcome="SUCCESS", detail="", db_path=None):
    """Record login, feature usage, config change, or error event into offline SQLite system_logs.
    The detail text is redacted (credentials / session values / tokens) before it is stored."""
    detail = redact_event_text(detail)
    try:
        path = db_path or os.path.join(tool_dir(), "fwaudit_history.db")
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect(path)
        try:
            _ensure_syslog_table(conn)
            conn.execute(
                "INSERT INTO system_logs (ts, user_name, role, category, action, outcome, detail) VALUES (?,?,?,?,?,?,?)",
                (ts, (user_name or "System")[:60], (role or "-")[:24], (category or "Feature")[:24], (action or "")[:64], (outcome or "SUCCESS")[:16], (detail or "")[:400]),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def query_system_logs(filter_mode="All", search="", limit=500, db_path=None):
    """Query system_logs with optional category/outcome filter and text search."""
    path = db_path or os.path.join(tool_dir(), "fwaudit_history.db")
    if not os.path.isfile(path):
        return [], {"total": 0, "logins": 0, "features": 0, "errors": 0}
    conn = sqlite3.connect(path)
    try:
        _ensure_syslog_table(conn)
        tot = conn.execute("SELECT COUNT(*) FROM system_logs").fetchone()[0]
        lg = conn.execute("SELECT COUNT(*) FROM system_logs WHERE category='Auth' AND outcome='SUCCESS'").fetchone()[0]
        ft = conn.execute("SELECT COUNT(*) FROM system_logs WHERE category='Feature'").fetchone()[0]
        er = conn.execute("SELECT COUNT(*) FROM system_logs WHERE outcome='FAILED'").fetchone()[0]
        wh, args = [], []
        if filter_mode == "Errors / Failed Only":
            wh.append("outcome IN ('FAILED', 'WARNING')")
        elif filter_mode == "Auth & Logins":
            wh.append("category='Auth'")
        elif filter_mode == "Feature Usage":
            wh.append("category='Feature'")
        elif filter_mode == "Config Changes":
            wh.append("category='Config'")
        q = (search or "").strip()
        if q:
            pat = "%" + q + "%"
            wh.append("(user_name LIKE ? OR action LIKE ? OR outcome LIKE ? OR detail LIKE ? OR category LIKE ?)")
            args.extend([pat, pat, pat, pat, pat])
        sql = "SELECT ts, user_name, role, category, action, outcome, detail FROM system_logs"
        if wh:
            sql += " WHERE " + " AND ".join(wh)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        rows = conn.execute(sql, args).fetchall()
        return rows, {"total": tot, "logins": lg, "features": ft, "errors": er}
    finally:
        conn.close()


def clear_system_logs(db_path=None):
    path = db_path or os.path.join(tool_dir(), "fwaudit_history.db")
    if not os.path.isfile(path):
        return
    conn = sqlite3.connect(path)
    try:
        _ensure_syslog_table(conn)
        conn.execute("DELETE FROM system_logs")
        conn.commit()
    finally:
        conn.close()


def _pdf_escape(s):
    s = str(s or "").encode("latin-1", "replace").decode("latin-1")
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def export_management_pdf(ctx, out_path):
    """Write a pure-Python offline A4 PDF Management Sign-Off Report (zero external dependencies)."""
    s = collections.Counter(ctx.verdicts[r.uid].status for r in ctx.rules)
    tot = max(len(ctx.rules), 1)
    rk_n = sum(1 for r in ctx.rules if ctx.verdicts[r.uid].risky_rule)
    score = max(0, min(1000, int(round(1000.0 * (s["NO"] / float(tot)) - 8.0 * rk_n - 12.0 * s["YES"]))))
    causes = collections.Counter(
        (ctx.verdicts[r.uid].pir_cause or classify_pir_cause(ctx.verdicts[r.uid], r))
        for r in ctx.rules if ctx.verdicts[r.uid].status in ("YES", "REVIEW")
    )
    pages_ops = []

    def _new_page():
        ops = [
            "0.03 0.12 0.30 rg 0 778 595 64 re f",
            "BT /F2 16 Tf 1 1 1 rg 36 812 Td (PolicyPulse - Firewall Change Audit Sign-Off Report) Tj ET",
            "BT /F1 9 Tf 0.85 0.90 0.98 rg 36 792 Td (DXC Technology | Report Date: %s | Operator: %s | Gate: %s) Tj ET" % (
                _pdf_escape(ctx.report_date), _pdf_escape(ctx.operator), _pdf_escape(ctx.status)
            ),
        ]
        return ops, 750

    ops, y = _new_page()

    def _line(txt, bold=False, size=10, step=15, color="0.06 0.09 0.16"):
        nonlocal ops, y
        if y < 48:
            pages_ops.append("\n".join(ops))
            ops, y = _new_page()
        fnt = "/F2" if bold else "/F1"
        ops.append("BT %s %d Tf %s rg 36 %d Td (%s) Tj ET" % (fnt, size, color, y, _pdf_escape(txt[:105])))
        y -= step

    _line("1. Executive Audit Summary & Health Score", bold=True, size=12, step=18, color="0.03 0.12 0.30")
    _line("Audit Health Score: %d / 1000   |   Firewall Coverage: %d / %d expected tabs" % (
        score, ctx.coverage_summary[0], ctx.coverage_summary[1]
    ), bold=True, size=10, step=16)
    _line("Total Rules Audited: %d   |   Compliant (NO): %d   |   Deviations (YES): %d   |   Review: %d   |   Risky: %d" % (
        len(ctx.rules), s["NO"], s["YES"], s["REVIEW"], rk_n
    ), size=10, step=20)

    _line("2. Firewall-Wise Breakdown", bold=True, size=12, step=18, color="0.03 0.12 0.30")
    by_fw = collections.OrderedDict()
    for r in ctx.rules:
        by_fw.setdefault(r.tab, []).append(r)
    for fname, frs in by_fw.items():
        fs = collections.Counter(ctx.verdicts[x.uid].status for x in frs)
        _line("  %-18s  Rules: %-4d  NO: %-4d  YES: %-4d  REVIEW: %-4d" % (fname[:18], len(frs), fs["NO"], fs["YES"], fs["REVIEW"]), size=9, step=14)

    y -= 6
    _line("3. Top PIR Root Causes", bold=True, size=12, step=18, color="0.03 0.12 0.30")
    if causes:
        for k, cnt in causes.most_common(8):
            _line("  - %-34s %d rule(s)" % (k, cnt), size=9, step=14)
    else:
        _line("  No PIR deviations or review items detected.", size=9, step=14)

    y -= 6
    _line("4. Top High-Risk / Deviating Rules", bold=True, size=12, step=18, color="0.03 0.12 0.30")
    top_r = sorted(
        [r for r in ctx.rules if ctx.verdicts[r.uid].status in ("YES", "REVIEW") or getattr(ctx.verdicts[r.uid], "risk_score", 0) >= 50],
        key=lambda x: (-getattr(ctx.verdicts[x.uid], "risk_score", 0), x.tab, x.name),
    )[:15]
    for r in top_r:
        v = ctx.verdicts[r.uid]
        _line("  [%s | Risk %d] %s / %s -> %s" % (v.status, getattr(v, "risk_score", 0), r.tab, r.name[:28], v.pir_cause or classify_pir_cause(v, r)), size=9, step=13)

    y -= 6
    _line("5. Chain of Custody (SHA-256 Evidence)", bold=True, size=12, step=18, color="0.03 0.12 0.30")
    _line("  Policy Config Hash: %s" % ctx.config_hash, size=9, step=14)
    for c_item in (ctx.input_custody + ctx.output_custody)[:12]:
        _line("  [%s] %s  sha256:%s" % (c_item["role"], c_item["name"][:34], c_item["sha256"][:32]), size=8, step=12)

    pages_ops.append("\n".join(ops))

    # Assemble minimal valid PDF 1.4
    objs = []
    objs.append("1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj")
    kids = " ".join("%d 0 R" % (5 + 2 * i) for i in range(len(pages_ops)))
    objs.append("2 0 obj << /Type /Pages /Kids [%s] /Count %d >> endobj" % (kids, len(pages_ops)))
    objs.append("3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj")
    objs.append("4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> endobj")
    for i, stream_str in enumerate(pages_ops):
        p_id = 5 + 2 * i
        c_id = 6 + 2 * i
        sb = stream_str.encode("latin-1", "replace")
        objs.append("%d 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >> endobj" % (p_id, c_id))
        objs.append("%d 0 obj << /Length %d >> stream\n%s\nendstream endobj" % (c_id, len(sb), stream_str))

    buf = bytearray(b"%PDF-1.4\n")
    offs = [0]
    for obj in objs:
        offs.append(len(buf))
        buf.extend((obj + "\n").encode("latin-1", "replace"))
    xref_pos = len(buf)
    buf.extend(("xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)).encode("ascii"))
    for o in offs[1:]:
        buf.extend(("%010d 00000 n \n" % o).encode("ascii"))
    buf.extend(("trailer << /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref_pos)).encode("ascii"))
    with open(out_path, "wb") as f:
        f.write(bytes(buf))
    return out_path


def classify_pir_cause(v, r):
    """Auto-classify a rule's PIR verdict into a specific operational root cause."""
    st = getattr(v, "status", "REVIEW")
    if st == "NO":
        return "No Issue"
    if st == "N/A":
        return "Removed / Excluded"
    # Decided from the verdict's structured evidence (ex_src / ex_dst /
    # ex_ports / unc / policy_flags), never from the free-text detail:
    # the detail always ends "RFC lines sharing these ports", which made
    # keyword matching tag almost every YES as "Port Mismatch".
    if getattr(r, "negated_src", False) or getattr(r, "negated_dst", False):
        return "Negated Source / Destination (!)"
    if not getattr(r, "chain", None):
        return "No RFC Number"
    flags = set(getattr(v, "policy_flags", []) or [])
    if "deny_deviation" in flags:
        return "Deny Rule Wider Than RFC"
    if "protocol_unclear" in flags:
        return "Protocol Unclear (RFC Port Type blank)"
    if "multi_rfc_union" in flags and st == "REVIEW":
        return "Approved Across Multiple RFCs"
    if getattr(v, "needed", None) or (st == "REVIEW" and not getattr(v, "rfc_used", None)):
        return "Missing RFC Sheet"
    ex_src, ex_dst = getattr(v, "ex_src", None), getattr(v, "ex_dst", None)
    ex_ports = getattr(v, "ex_ports", None)
    if st == "REVIEW":
        if getattr(r, "src_unresolved", None) or getattr(r, "dst_unresolved", None) or getattr(r, "svc_unresolved", None):
            return "Unresolved Objects / Services"
        return "Needs Manual Review"
    # st == "YES" from here
    if ex_ports:
        if getattr(r, "any_service", False):
            return "Service ANY (all ports)"
        # every extra port is approved under the other protocol -> protocol
        swap = {"tcp": "udp", "udp": "tcp"}
        other = PortSet([(swap[p], lo, hi) for p, lo, hi in ex_ports.items() if p in swap])
        rfc_ports = getattr(v, "rfc_ports", None)
        if other and rfc_ports is not None and not (other - rfc_ports):
            return "Protocol Mismatch (TCP/UDP)"
        return "Port Not In RFC"
    if (ex_src and ex_src.is_any()) or (ex_dst and ex_dst.is_any()) or \
            (ex_src and ex_src.count() >= 65536) or (ex_dst and ex_dst.count() >= 65536):
        return "Unapproved Broad CIDR / ANY"
    if ex_src and ex_dst:
        return "Source & Destination Mismatch"
    if ex_src:
        return "Source Mismatch"
    if ex_dst:
        return "Destination Mismatch"
    if getattr(v, "unc", 0):
        return "Combined Flow Not Approved (cross-product)"
    if getattr(r, "enabled", True) is False:
        return "Disabled Rule"
    return "Other Deviation"


def check_rfc_quality(sheets, cfg=None):
    """Pre-audit validation of RFC port sheets for missing ports, invalid IPs, ANY rules, missing owners, and duplicates."""
    issues = []
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    total_lines = 0
    for num in sorted(sheets or {}):
        sh = sheets[num]
        if not sh.lines:
            counts["HIGH"] += 1
            issues.append(("HIGH", "RFC" + num, "-", sh.filename, "Empty RFC Sheet", "No firewall rule lines could be parsed from this RFC file."))
            continue
        seen_lines = set()
        for ln in sh.lines:
            total_lines += 1
            sr_txt = str(ln.sr) if ln.sr is not None else "?"
            sh_lbl = ln.sheet or sh.filename
            if not ln.src or not ln.dst:
                counts["HIGH"] += 1
                issues.append(("HIGH", "RFC" + num, sr_txt, sh_lbl, "Missing / Invalid IP or CIDR", "Source or destination IP/CIDR could not be parsed."))
            elif ln.unparsed_addr:
                counts["HIGH"] += 1
                issues.append(("HIGH", "RFC" + num, sr_txt, sh_lbl, "Unparsed Address Token", ", ".join(ln.unparsed_addr[:4])))
            if not ln.ports:
                counts["HIGH"] += 1
                issues.append(("HIGH", "RFC" + num, sr_txt, sh_lbl, "Missing Port / Service", "No valid TCP/UDP/ICMP port found on this RFC line."))
            elif ln.unk_ports:
                counts["MEDIUM"] += 1
                issues.append(("MEDIUM", "RFC" + num, sr_txt, sh_lbl, "Unresolved Port Label", ", ".join(ln.unk_ports[:4])))
            if (ln.src and ln.src.is_any()) or (ln.dst and ln.dst.is_any()):
                counts["MEDIUM"] += 1
                issues.append(("MEDIUM", "RFC" + num, sr_txt, sh_lbl, "Broad ANY Access", "RFC requests ANY source or ANY destination; confirm business justification."))
            if ln.ports_assumed_proto:
                counts["LOW"] += 1
                issues.append(("LOW", "RFC" + num, sr_txt, sh_lbl, "Missing Protocol (Assumed TCP)", "Port listed without TCP/UDP prefix; defaulted to TCP."))
            if (not ln.src_owners) or (not ln.dst_owners):
                counts["LOW"] += 1
                issues.append(("LOW", "RFC" + num, sr_txt, sh_lbl, "Missing Asset Owner", "Source or destination owner column is blank on this RFC line."))
            sig = (ln.src.fmt() if ln.src else "", ln.dst.fmt() if ln.dst else "", ln.ports.fmt() if ln.ports else "")
            if any(sig):
                if sig in seen_lines:
                    counts["MEDIUM"] += 1
                    issues.append(("MEDIUM", "RFC" + num, sr_txt, sh_lbl, "Duplicate RFC Line", "Identical Source, Destination, and Ports appear earlier in this RFC."))
                else:
                    seen_lines.add(sig)
    return {
        "total_sheets": len(sheets or {}),
        "total_lines": total_lines,
        "issues": issues,
        "counts": counts,
    }


def export_executive_trend_html(ctx, out_path):
    """Export a standalone offline Executive Trend & Audit Health HTML report."""
    import html as _html
    s = collections.Counter(ctx.verdicts[r.uid].status for r in ctx.rules)
    tot = max(len(ctx.rules), 1)
    rk_n = sum(1 for r in ctx.rules if ctx.verdicts[r.uid].risky_rule)
    score = max(0, min(1000, int(round(1000.0 * (s["NO"] / float(tot)) - 8.0 * rk_n - 12.0 * s["YES"]))))
    tier = "Strong" if score >= 800 else ("Moderate" if score >= 550 else "Needs Attention")
    causes = collections.Counter(
        (ctx.verdicts[r.uid].pir_cause or classify_pir_cause(ctx.verdicts[r.uid], r))
        for r in ctx.rules if ctx.verdicts[r.uid].status in ("YES", "REVIEW")
    )
    jobs = list(reversed(load_job_log()[:10]))
    pts_ok, pts_yes = [], []
    w, h = 680, 180
    for i, jb in enumerate(jobs):
        jt = max(jb.get("rules", 1), 1)
        px = 40 + (w - 80) * (i / float(max(len(jobs) - 1, 1))) if len(jobs) > 1 else w / 2.0
        py_ok = h - 28 - (h - 52) * (jb.get("pir_no", 0) / float(jt))
        py_yes = h - 28 - (h - 52) * (jb.get("pir_yes", 0) / float(jt))
        pts_ok.append("%.1f,%.1f" % (px, py_ok))
        pts_yes.append("%.1f,%.1f" % (px, py_yes))
    svg_ok = " ".join(pts_ok)
    svg_yes = " ".join(pts_yes)
    rq = getattr(ctx, "rfc_quality", {}) or {}
    rqc = rq.get("counts", {})
    top_devs = [r for r in ctx.rules if ctx.verdicts[r.uid].status in ("YES", "REVIEW")][:20]
    dev_rows = "".join(
        "<tr><td>%s</td><td>%s</td><td><span class='badge %s'>%s</span></td><td>%s</td><td>%s</td></tr>" % (
            _html.escape(r.tab),
            _html.escape(r.name),
            "bad" if ctx.verdicts[r.uid].status == "YES" else "warn",
            _html.escape(ctx.verdicts[r.uid].status),
            _html.escape(ctx.verdicts[r.uid].pir_cause or classify_pir_cause(ctx.verdicts[r.uid], r)),
            _html.escape((ctx.verdicts[r.uid].detail or "")[:140]),
        )
        for r in top_devs
    )
    cause_bars = "".join(
        "<div class='cbar'><span>%s</span><b>%d</b></div>" % (_html.escape(k), v)
        for k, v in causes.most_common(8)
    ) or "<p class='muted'>No PIR deviations or review items in this run.</p>"
    html_doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>PolicyPulse Executive Trend Report</title>
<style>
body{{margin:0;font-family:'Segoe UI',Arial,sans-serif;background:#0F172A;color:#E2E8F0;padding:24px}}
.wrap{{max-width:1180px;margin:0 auto}}
.hdr{{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #334155;padding-bottom:14px;margin-bottom:20px}}
.brand{{font-size:22px;font-weight:700}}.brand span{{color:#FF7A45}}
.kpis{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:18px}}
.card{{background:#1E293B;border:1px solid #334155;border-radius:10px;padding:14px}}
.kval{{font-size:26px;font-weight:700;margin-top:4px}}.klbl{{font-size:12px;color:#94A3B8;text-transform:uppercase}}
.grid2{{display:grid;grid-template-columns:2fr 1fr;gap:14px;margin-bottom:18px}}
.cbar{{display:flex;justify-content:space-between;padding:6px 10px;background:#0F172A;border-radius:6px;margin-bottom:6px;font-size:13px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #334155}}
th{{color:#94A3B8;font-size:11px;text-transform:uppercase}}.badge{{padding:2px 8px;border-radius:12px;font-weight:700;font-size:11px}}
.bad{{background:#7F1D1D;color:#FCA5A5}}.warn{{background:#78350F;color:#FDE68A}}.muted{{color:#94A3B8;font-size:13px}}
</style></head><body><div class="wrap">
<div class="hdr"><div><div class="brand">Policy<span>PULSE</span> — Executive Audit &amp; Trend Report</div>
<div class="muted">Report Date: {_html.escape(str(ctx.report_date))} | Overall Gate: {_html.escape(ctx.status)} | Generated offline</div></div>
<div class="card" style="padding:10px 16px"><div class="klbl">Audit Health Score</div><div class="kval" style="color:#22C55E">{score} / 1000 <span style="font-size:13px;color:#94A3B8">({tier})</span></div></div></div>
<div class="kpis">
<div class="card"><div class="klbl">Total Rules</div><div class="kval">{len(ctx.rules)}</div></div>
<div class="card"><div class="klbl">Compliant (NO)</div><div class="kval" style="color:#22C55E">{s["NO"]}</div></div>
<div class="card"><div class="klbl">Deviations (YES)</div><div class="kval" style="color:#EF4444">{s["YES"]}</div></div>
<div class="card"><div class="klbl">Pending Review</div><div class="kval" style="color:#F59E0B">{s["REVIEW"]}</div></div>
<div class="card"><div class="klbl">RFC Quality Issues</div><div class="kval" style="color:#38BDF8">{rqc.get("HIGH",0)}H / {rqc.get("MEDIUM",0)}M</div></div>
</div>
<div class="grid2">
<div class="card"><div class="klbl" style="margin-bottom:8px">Multi-Run Compliance &amp; Deviation Trend (Last {len(jobs)} Runs)</div>
<svg width="100%" viewBox="0 0 {w} {h}" style="background:#0B1324;border-radius:8px">
<polyline fill="none" stroke="#22C55E" stroke-width="3" points="{svg_ok}"/>
<polyline fill="none" stroke="#EF4444" stroke-width="2.5" points="{svg_yes}"/>
</svg><div class="muted" style="margin-top:6px">Green = Compliant % &nbsp;|&nbsp; Red = Deviation %</div></div>
<div class="card"><div class="klbl" style="margin-bottom:8px">PIR Root-Cause Breakdown</div>{cause_bars}</div>
</div>
<div class="card"><div class="klbl" style="margin-bottom:8px">Top PIR Deviations &amp; Review Items</div>
<table><thead><tr><th>Firewall</th><th>Rule Name</th><th>Verdict</th><th>Root Cause</th><th>Detail</th></tr></thead><tbody>{dev_rows}</tbody></table></div>
</div></body></html>"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    return out_path


def finalize_review(ctx, overrides_path=None, require_approval=True):
    """Apply overrides then compute confidence for every rule."""
    data = load_overrides(overrides_path) if overrides_path else {"overrides": []}
    ctx.overrides_path = overrides_path or ""
    ctx.override_stats = apply_overrides(ctx, data, require_approval)
    for r in ctx.rules:
        v = ctx.verdicts[r.uid]
        if v.tool_status is None:
            v.tool_status = v.status
        v.confidence, v.confidence_why = compute_confidence(r, v, ctx.sheets)
        v.pir_cause = classify_pir_cause(v, r)
        rec_s = smax_record(ctx.smax, r, ctx.cfg) if ctx.smax else None
        v.risk_score, v.risk_tier = compute_rule_risk_score(r, v, rec_s, ctx.report_date)
    return ctx.override_stats


def _resolve_overrides(cfg, overrides_path=None):
    if overrides_path is False or overrides_path == "":
        return None
    if overrides_path:
        return overrides_path
    f = (cfg.get("review") or {}).get("overrides_file") or ""
    if not f:
        return None
    if not os.path.isabs(f):
        f = os.path.join(tool_dir(), f)
    return f if os.path.isfile(f) else None


def results_to_dict(ctx, max_lines=200):
    """Everything a reviewer needs, as plain JSON-able data (used by the
    web UI and by `run --json`)."""
    rules = []
    used_sheets = ctx.sheets
    for r in ctx.rules:
        v = ctx.verdicts[r.uid]
        own = ctx.owners.get(r.uid, ("", ""))
        app = ctx.apps.get(r.uid, ("", ""))
        ev = []
        used_pairs = set((n, sr) for n, sr in v.lines_used)
        for n in (v.rfc_used or []):
            sh = used_sheets.get(n)
            if not sh:
                continue
            for ln in sh.lines[:max_lines]:
                ev.append({
                    "rfc": n, "sr": ln.sr, "sheet": ln.sheet, "row": ln.row,
                    "src": ln.src_text, "dst": ln.dst_text, "port": ln.port_text,
                    "ports": ln.ports.fmt(),
                    "direction": ln.direction, "justification": ln.justification,
                    "src_hit": bool(r.src and ln.src.overlaps(r.src)),
                    "dst_hit": bool(r.dst and ln.dst.overlaps(r.dst)),
                    "port_hit": bool(r.ports and ln.ports.overlaps(r.ports)),
                    "used": (n, ln.sr) in used_pairs,
                    "file": sh.filename,
                })
        ov = getattr(v, "override", None)
        rules.append({
            "uid": r.uid, "tab": r.tab, "tab_row": r.tab_row,
            "firewall": r.cons.report.device if r.cons else "",
            "file": r.file, "file_row": r.file_row,
            "change_type": r.change_type, "name": r.name,
            "action": r.action, "enabled": r.enabled,
            "description": r.description,
            "rfcs": list(r.chain), "rfc_used": list(v.rfc_used),
            "rfc_missing": list(v.rfc_missing),
            "src": r.src.summary(8) if r.src else "",
            "dst": r.dst.summary(8) if r.dst else "",
            "services": ", ".join(r.svc_tokens), "ports": r.ports.fmt(),
            "status": v.status, "tool_status": v.tool_status or v.status,
            "detail": v.detail, "notes": list(v.notes),
            "merged_note": v.merged_note,
            "lines_used": fmt_lines(v.lines_used),
            "risky": bool(v.risky_rule), "risky_ports": list(v.risky_ports),
            "not_approved": {"src": v.ex_src.fmt() if v.ex_src else "",
                             "dst": v.ex_dst.fmt() if v.ex_dst else "",
                             "ports": v.ex_ports.fmt() if v.ex_ports else ""},
            "confidence": getattr(v, "confidence", ""),
            "confidence_why": getattr(v, "confidence_why", ""),
            "fingerprint": getattr(v, "fingerprint", "") or rule_fingerprint(r),
            "override": ov,
            "asset_owner": own[0] if own else "",
            "application": app[0] if app else "",
            "explain": [list(x) for x in explain_verdict(r, v)],
            "evidence": ev,
        })
    st = collections.Counter(x["status"] for x in rules)
    tst = collections.Counter(x["tool_status"] for x in rules)
    os_ = getattr(ctx, "override_stats", {}) or {}
    return {
        "tool_version": VERSION,
        "run_time": ctx.run_time,
        "report_date": ctx.report_date.strftime("%Y-%m-%d"),
        "operator": ctx.operator,
        "config_hash": ctx.config_hash,
        "status": ctx.status,
        "counts": dict(st), "tool_counts": dict(tst),
        "confidence_counts": dict(collections.Counter(x["confidence"] for x in rules)),
        "overrides": {k: len(os_.get(k, [])) for k in ("applied", "stale", "expired", "pending", "unused")},
        "warnings": [list(w) for w in ctx.warnings],
        "sheet_problems": [list(p) for p in ctx.sheet_problems],
        "rfc_sheets": [
            {"rfc": s.number, "file": s.filename,
             "sheets": getattr(s, "sheets", [s.sheet]),
             "layouts": [list(x) for x in getattr(s, "layouts", [])],
             "lines": len(s.lines), "warnings": list(s.warnings)}
            for s in sorted(ctx.sheets.values(), key=lambda x: x.number)
        ],
        "input_custody": ctx.input_custody,
        "output_custody": ctx.output_custody,
        "rules": rules,
    }


def _reviewer_sheet(ctx, ws):
    title_block(
        ws, "Reviewer Overrides — Tool Verdict vs Final Verdict",
        ["Final verdicts in this workbook include approved reviewer"
         " overrides. The tool verdict is kept for audit.",
         "Overrides file: %s" % (getattr(ctx, "overrides_path", "") or "(none)")],
    )
    hdr = ["Tab", "Row in tab", "Rule name", "Change type", "Tool verdict",
           "Final verdict", "State", "Reason", "Comment", "Proposed by",
           "Proposed at", "Approved by", "Approved at", "Expires",
           "Fingerprint"]
    rows = []
    st = getattr(ctx, "override_stats", {}) or {}
    for kind, label in (("applied", "APPLIED"), ("pending", "PENDING APPROVAL"),
                        ("stale", "NOT APPLIED - RULE CHANGED"),
                        ("expired", "EXPIRED")):
        for r, ov in st.get(kind, []):
            v = ctx.verdicts[r.uid]
            rows.append([
                r.tab, r.tab_row, r.name, r.change_type,
                v.tool_status or v.status,
                v.status if kind == "applied" else ov.get("final_status", ""),
                label, ov.get("reason", ""), ov.get("comment", ""),
                ov.get("by", ""), ov.get("at", ""), ov.get("approved_by", ""),
                ov.get("approved_at", ""), ov.get("expires", ""),
                ov.get("fingerprint", ""),
            ])
    for ov in st.get("unused", []):
        rows.append([ov.get("tab", ""), "", ov.get("rule", ""),
                     ov.get("change_type", ""), "", ov.get("final_status", ""),
                     "NOT IN THIS RUN", ov.get("reason", ""),
                     ov.get("comment", ""), ov.get("by", ""), ov.get("at", ""),
                     ov.get("approved_by", ""), ov.get("approved_at", ""),
                     ov.get("expires", ""), ov.get("fingerprint", "")])
    table(ws, 5, hdr, rows,
          [12, 8, 30, 10, 10, 10, 22, 30, 40, 14, 18, 14, 18, 12, 26],
          status_cols=(5, 6), center_cols=(2, 4))


def owner_key(name):
    words = re.sub(r'[.,]+', ' ', name.lower()).split()
    while len(words) > 1 and words[0] in OWNER_TITLES:
        words.pop(0)
    return " ".join(words)


def _add_owners(bucket, names, ignore):
    for n in names:
        k = owner_key(n)
        if k and k not in ignore and k not in bucket:
            bucket[k] = n


def asset_owner(rule, sheets, cfg, smax=None):
    """Return (text, basis). Read from the RFC sheet, never guessed."""
    ac = cfg["asset_owner"]
    ignore = set(owner_key(x) for x in ac["ignore"])
    chain = effective_rfcs(rule, cfg, sheets)
    lines = [(n, ln) for n in chain for ln in sheets[n].lines]
    hit = [
        (n, ln)
        for n, ln in lines
        if (rule.src.overlaps(ln.src) and rule.dst.overlaps(ln.dst))
        or (
            ln.bidirectional
            and rule.src.overlaps(ln.dst)
            and rule.dst.overlaps(ln.src)
        )
    ]
    how = " (lines matching the rule)"
    if not hit:
        hit = lines
        how = " (all lines; none matches the rule's addresses)"
    src, dst = collections.OrderedDict(), collections.OrderedDict()
    for n, ln in hit:
        _add_owners(src, ln.src_owners, ignore)
        _add_owners(dst, ln.dst_owners, ignore)
    s, d = list(src.values()), list(dst.values())
    show = ac["show"]
    if show == "source":
        text = "; ".join(s)
    elif show == "destination":
        text = "; ".join(d)
    elif s and set(src) == set(dst):
        text = "; ".join(s)
    else:
        parts = []
        if s:
            parts.append("Source: " + "; ".join(s))
        if d:
            parts.append("Destination: " + "; ".join(d))
        text = " | ".join(parts)
    if text:
        return text, fmt_lines([(n, ln.sr) for n, ln in hit]) + how
    rec = None
    if smax and ac["smax_fallback"]:
        rec = smax_record(smax, rule, cfg)
    if rec and rec.get("asset_owner"):
        return rec["asset_owner"], "SMAX export (RFC sheet has none)"
    if not rule.chain:
        return "", "no RFC number in the rule"
    if not chain:
        return "", "RFC sheet not provided"
    return "", "no owner written in the RFC sheet"

def rule_application(rule, sheets, cfg, smax=None):
    """Return Application string from RFC sheet (Source/Dest Application), with SMAX fallback."""
    ac = cfg["asset_owner"]
    ignore = set(owner_key(x) for x in ac["ignore"])
    chain = effective_rfcs(rule, cfg, sheets)
    lines = [(n, ln) for n in chain for ln in sheets[n].lines]
    hit = [
        (n, ln)
        for n, ln in lines
        if (rule.src.overlaps(ln.src) and rule.dst.overlaps(ln.dst))
        or (
            ln.bidirectional
            and rule.src.overlaps(ln.dst)
            and rule.dst.overlaps(ln.src)
        )
    ]
    if not hit:
        hit = lines
    src_b, dst_b = collections.OrderedDict(), collections.OrderedDict()
    for _, ln in hit:
        for a in ln.src_apps:
            k = re.sub(r"\s+", " ", a.lower()).strip()
            if k and k not in ignore and k not in src_b:
                src_b[k] = a
        for a in ln.dst_apps:
            k = re.sub(r"\s+", " ", a.lower()).strip()
            if k and k not in ignore and k not in dst_b:
                dst_b[k] = a
    s, d = list(src_b.values()), list(dst_b.values())
    if s and set(src_b) == set(dst_b):
        text = "; ".join(s)
    else:
        parts = []
        if s:
            parts.append("Source: " + "; ".join(s))
        if d:
            parts.append("Destination: " + "; ".join(d))
        text = " | ".join(parts)
    if text:
        return text
    if smax and ac["smax_fallback"]:
        rec = smax_record(smax, rule, cfg)
        if rec and rec.get("application"):
            return rec["application"]
    return ""



# === xlsx writer (zipfile + xml only) ===
def sty(
    bold=False,
    italic=False,
    color="000000",
    size=10,
    fill=None,
    border=True,
    h=None,
    v="top",
    wrap=True,
    fmt=None,
):
    return (bold, italic, color, size, fill, border, h, v, wrap, fmt)


NORM = sty()
BOLD = sty(bold=True, border=False, wrap=False)
HEAD = sty(bold=True, color="FFFFFF", fill="1F3864", v="center")
AUTOHEAD = sty(bold=True, color="FFFFFF", fill="2E75B6", v="center")
TITLE = sty(
    bold=True, color="1F3864", size=14, border=False, wrap=False
)
SUB = sty(italic=True, color="595959", border=False, wrap=False)
CENTER = sty(h="center")
YELLOW = sty(fill="FFEB9C")
STATUS_FILL = {
    "YES": ("FFC7CE", "9C0006"),
    "NO": ("C6EFCE", "006100"),
    "REVIEW": ("FFEB9C", "9C5700"),
    "N/A": ("E7E6E6", "595959"),
    "Correctly Implemented": ("C6EFCE", "006100"),
    "Incorrectly Implemented": ("FFC7CE", "9C0006"),
    "Partially Implemented": ("FFEB9C", "9C5700"),
    "Not Implemented": ("FFC7CE", "9C0006"),
    "Unable to Verify": ("FFEB9C", "9C5700"),
    "PIR Verified": ("C6EFCE", "006100"),
    "PIR Deviation Found": ("FFC7CE", "9C0006"),
    "PIR Failed": ("FFC7CE", "9C0006"),
    "PIR Pending": ("FFEB9C", "9C5700"),
    "PIR Evidence Missing": ("FFEB9C", "9C5700"),
    "PASS": ("C6EFCE", "006100"),
    "ATTENTION REQUIRED": ("FFC7CE", "9C0006"),
    "INCOMPLETE": ("FFEB9C", "9C5700"),
    "OK": ("C6EFCE", "006100"),
    "MISMATCH": ("FFC7CE", "9C0006"),
    "Covered": ("C6EFCE", "006100"),
    "Partially covered": ("FFEB9C", "9C5700"),
    "Not found": ("FFC7CE", "9C0006"),
    "ERROR": ("FFC7CE", "9C0006"),
    "WARN": ("FFEB9C", "9C5700"),
    "INFO": ("DDEBF7", "1F3864"),
}


def status_sty(v):
    if isinstance(v, str) and v in STATUS_FILL:
        bg, fg = STATUS_FILL[v]
        return sty(bold=True, color=fg, fill=bg, h="center")
    return None


def _colname(n):
    s = ""
    while n:
        n, rem = divmod(n - 1, 26)
        s = chr(65 + rem) + s
    return s


def _safe(v):
    if isinstance(v, str):
        v = "".join(
            ch
            for ch in v
            if ch in "\n\t"
            or (
                ord(ch) >= 32
                and ord(ch) not in (0xFFFE, 0xFFFF)
                and not 0xD800 <= ord(ch) <= 0xDFFF
            )
        )
        if len(v) > 32000:
            v = v[:31980] + " ...(truncated)"
    return v


class Sheet(object):
    def __init__(self, name):
        self.name = name
        self.cells, self.widths, self.heights, self.merges = (
            {},
            {},
            {},
            [],
        )
        self.freeze = self.filter = self.zoom = None
        self.fit, self.grid = False, True
        self.validations = []  # [(sqref, [allowed values])] -> in-cell dropdowns

    def put(self, r, c, v, style=NORM):
        style = style or NORM
        if (
            isinstance(v, (datetime.date, datetime.datetime))
            and style[9] is None
        ):
            style = style[:9] + ("DD-MMM-YYYY",)
        self.cells[(r, c)] = (_safe(v), style)

    def raw(self, r, c, v):
        self.cells[(r, c)] = (_safe(v), None)

    def val(self, r, c):
        return self.cells.get((r, c), (None, None))[0]

    def restyle(self, r, c, style):
        if style and (r, c) in self.cells:
            self.cells[(r, c)] = (self.cells[(r, c)][0], style)

    def set_widths(self, ws_):
        for i, w in enumerate(ws_, 1):
            self.widths[i] = w

    def widen(self, i, w):
        self.widths[i] = max(self.widths.get(i, 0), w)

    def merge(self, r1, c1, r2, c2):
        self.merges.append(
            "%s%d:%s%d" % (_colname(c1), r1, _colname(c2), r2)
        )


class Book(object):
    def __init__(self):
        self.sheets, self._xf, self._xfs = [], {}, []
        self.xf(sty(border=False, wrap=False, v=None))

    def sheet(self, name):
        ws = Sheet(name)
        self.sheets.append(ws)
        return ws

    def xf(self, style):
        if style not in self._xf:
            self._xf[style] = len(self._xfs)
            self._xfs.append(style)
        return self._xf[style]

    def _cell(self, r, c, v, style):
        ref = "%s%d" % (_colname(c), r)
        s = self.xf(style) if style else 0
        sa = ' s="%d"' % s if s else ""
        if v is None:
            return '<c r="%s"%s/>' % (ref, sa)
        if isinstance(v, bool):
            return '<c r="%s"%s t="b"><v>%d</v></c>' % (
                ref,
                sa,
                1 if v else 0,
            )
        if isinstance(v, (int, float)):
            return '<c r="%s"%s><v>%s</v></c>' % (ref, sa, repr(v))
        if isinstance(v, (datetime.date, datetime.datetime)):
            d = (
                v
                if isinstance(v, datetime.datetime)
                else datetime.datetime(v.year, v.month, v.day)
            )
            delta = d - datetime.datetime(1899, 12, 30)
            return '<c r="%s"%s><v>%s</v></c>' % (
                ref,
                sa,
                repr(delta.days + delta.seconds / 86400.0),
            )
        return (
            '<c r="%s"%s t="inlineStr"><is><t'
            ' xml:space="preserve">%s</t></is></c>'
            % (ref, sa, _xesc(str(v)))
        )

    def _sheet_xml(self, ws, first):
        rows = {}
        for (r, c), (v, s) in ws.cells.items():
            rows.setdefault(r, []).append((c, v, s))
        for r in ws.heights:
            rows.setdefault(r, [])
        maxr = max(rows) if rows else 1
        maxc = max([c for (r, c) in ws.cells] or [1])
        o = [
            '<?xml version="1.0" encoding="UTF-8"'
            ' standalone="yes"?>\n<worksheet xmlns="%s">' % _NS[1:-1]
        ]
        if ws.fit:
            o.append('<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>')
        o.append('<dimension ref="A1:%s%d"/>' % (_colname(maxc), maxr))
        view = '<sheetView workbookViewId="0"%s%s%s>' % (
            ' tabSelected="1"' if first else "",
            "" if ws.grid else ' showGridLines="0"',
            ' zoomScale="%d"' % ws.zoom if ws.zoom else "",
        )
        if ws.freeze:
            fr, fc = ws.freeze
            xs, ys = fc - 1, fr - 1
            pane = (
                "bottomRight"
                if xs and ys
                else ("topRight" if xs else "bottomLeft")
            )
            view += (
                '<pane%s%s topLeftCell="%s%d" activePane="%s"'
                ' state="frozen"/><selection pane="%s"/>'
                % (
                    ' xSplit="%d"' % xs if xs else "",
                    ' ySplit="%d"' % ys if ys else "",
                    _colname(fc),
                    fr,
                    pane,
                    pane,
                )
            )
        o.append("<sheetViews>%s</sheetView></sheetViews>" % view)
        o.append('<sheetFormatPr defaultRowHeight="15"/>')
        if ws.widths:
            o.append(
                "<cols>%s</cols>"
                % "".join(
                    '<col min="%d" max="%d" width="%s"'
                    ' customWidth="1"/>' % (c, c, w)
                    for c, w in sorted(ws.widths.items())
                )
            )
        o.append("<sheetData>")
        for r in sorted(rows):
            ht = (
                ' ht="%s" customHeight="1"' % ws.heights[r]
                if r in ws.heights
                else ""
            )
            o.append(
                '<row r="%d"%s>%s</row>'
                % (
                    r,
                    ht,
                    "".join(
                        self._cell(r, c, v, s)
                        for c, v, s in sorted(
                            rows[r], key=lambda x: x[0]
                        )
                    ),
                )
            )
        o.append("</sheetData>")
        if ws.filter:
            o.append('<autoFilter ref="%s"/>' % ws.filter)
        if ws.merges:
            o.append(
                '<mergeCells count="%d">%s</mergeCells>'
                % (
                    len(ws.merges),
                    "".join(
                        '<mergeCell ref="%s"/>' % m for m in ws.merges
                    ),
                )
            )
        vals = getattr(ws, "validations", None) or []
        if vals:
            o.append('<dataValidations count="%d">%s</dataValidations>' % (len(vals), "".join(
                '<dataValidation type="list" allowBlank="1" showErrorMessage="1" sqref="%s">'
                '<formula1>"%s"</formula1></dataValidation>'
                % (_xesc(ref), _xesc(",".join(str(x).replace(",", " ").replace('"', "'") for x in items)))
                for ref, items in vals)))
        o.append(
            '<pageMargins left="0.5" right="0.5" top="0.6" bottom="0.6"'
            ' header="0.3" footer="0.3"/>'
        )
        o.append(
            '<pageSetup paperSize="9" orientation="landscape"%s/>'
            % (' fitToWidth="1" fitToHeight="0"' if ws.fit else "")
        )
        o.append("</worksheet>")
        return "".join(o)

    def _styles_xml(self):
        fonts, fills, nfs, xfs = {}, {}, {}, []
        for b, i, col, size, fill, border, h, v, wrap, fmt in self._xfs:
            fo = fonts.setdefault((b, i, col, size), len(fonts))
            fi = fills.setdefault(fill, len(fills) + 2) if fill else 0
            nf = nfs.setdefault(fmt, 164 + len(nfs)) if fmt else 0
            al = "".join(
                [
                    ' horizontal="%s"' % h if h else "",
                    ' vertical="%s"' % v if v else "",
                    ' wrapText="1"' if wrap else "",
                ]
            )
            xfs.append(
                '<xf numFmtId="%d" fontId="%d" fillId="%d"'
                ' borderId="%d" xfId="0" applyNumberFormat="1"'
                ' applyFont="1" applyFill="1" applyBorder="1"'
                ' applyAlignment="1"><alignment%s/></xf>'
                % (nf, fo, fi, 1 if border else 0, al)
            )
        font_xml = "".join(
            '<font>%s%s<sz val="%d"/><color rgb="FF%s"/><name'
            ' val="Arial"/></font>'
            % (
                "<b/>" if k[0] else "",
                "<i/>" if k[1] else "",
                k[3],
                k[2],
            )
            for k, _ in sorted(fonts.items(), key=lambda x: x[1])
        )
        fill_xml = (
            '<fill><patternFill'
            ' patternType="none"/></fill><fill><patternFill'
            ' patternType="gray125"/></fill>'
            + "".join(
                '<fill><patternFill patternType="solid"><fgColor'
                ' rgb="FF%s"/><bgColor'
                ' indexed="64"/></patternFill></fill>' % k
                for k, _ in sorted(fills.items(), key=lambda x: x[1])
            )
        )
        side = '<%s style="thin"><color rgb="FFBFBFBF"/></%s>'
        border_xml = (
            "<border><left/><right/><top/><bottom/><diagonal/></"
            "border><border>%s</border>"
            % "".join(
                side % (s, s)
                for s in ("left", "right", "top", "bottom")
            )
            + ""
        )
        nf_xml = "".join(
            '<numFmt numFmtId="%d" formatCode="%s"/>' % (i, _xesc(c))
            for c, i in nfs.items()
        )
        return (
            '<?xml version="1.0" encoding="UTF-8"'
            ' standalone="yes"?>\n<styleSheet xmlns="%s">%s<fonts'
            ' count="%d">%s</fonts><fills count="%d">%s</fills><borders'
            ' count="2">%s</borders><cellStyleXfs count="1"><xf'
            ' numFmtId="0" fontId="0" fillId="0"'
            ' borderId="0"/></cellStyleXfs><cellXfs'
            ' count="%d">%s</cellXfs><cellStyles count="1"><cellStyle'
            ' name="Normal" xfId="0"'
            ' builtinId="0"/></cellStyles></styleSheet>'
            % (
                _NS[1:-1],
                (
                    '<numFmts count="%d">%s</numFmts>'
                    % (len(nfs), nf_xml)
                    if nfs
                    else ""
                ),
                len(fonts),
                font_xml,
                len(fills) + 2,
                fill_xml,
                border_xml,
                len(xfs),
                "".join(xfs),
            )
        )

    def save(self, path):
        sheets_xml = [
            self._sheet_xml(ws, i == 0)
            for i, ws in enumerate(self.sheets)
        ]
        styles = self._styles_xml()
        n = len(self.sheets)
        ct = (
            '<?xml version="1.0" encoding="UTF-8"'
            ' standalone="yes"?>\n<Types'
            ' xmlns="http://schemas.openxmlformats.'
            'org/package/2006/content-types"><Default Extension="rels"'
            ' ContentType="application/vnd.openxmlformats-'
            'package.relationships+xml"/><Default Extension="xml"'
            ' ContentType="application/xml"/><Override '
            'PartName="/xl/workbook.xml"'
            ' ContentType="application/vnd.openxmlformats-'
            'officedocument.spreadsheetml.'
            'sheet.main+xml"/><Override PartName="/xl/styles.xml"'
            ' ContentType="application/vnd.openxmlformats-'
            'officedocument.spreadsheetml.styles+xml"/>%s</Types>'
            % "".join(
                '<Override PartName="/xl/worksheets/sheet%d.xml"'
                ' ContentType="application/vnd.openxmlformats-'
                'officedocument.spreadsheetml.worksheet+xml"/>'
                % (i + 1)
                for i in range(n)
            )
        )
        rels = (
            '<?xml version="1.0" encoding="UTF-8"'
            ' standalone="yes"?>\n<Relationships'
            ' xmlns="http://schemas.openxmlformats.org/package/2006/'
            'relationships"><Relationship'
            ' Id="rId1"'
            ' Type="http://schemas.openxmlformats.org/officeDocument/'
            '2006/relationships/officeDocument"'
            ' Target="xl/workbook.xml"/></Relationships>'
        )
        rid = _OFF + "/relationships"
        wb = (
            '<?xml version="1.0" encoding="UTF-8"'
            ' standalone="yes"?>\n<workbook xmlns="%s"'
            ' xmlns:r="%s"><bookViews><workbookView'
            ' activeTab="0"/></bookViews><sheets>%s</sheets></workbook>'
            % (
                _NS[1:-1],
                rid,
                "".join(
                    '<sheet name="%s" sheetId="%d" r:id="rId%d"/>'
                    % (_xesc(ws.name, {'"': "&quot;"}), i + 1, i + 1)
                    for i, ws in enumerate(self.sheets)
                ),
            )
        )
        wbrels = (
            '<?xml version="1.0" encoding="UTF-8"'
            ' standalone="yes"?>\n<Relationships'
            ' xmlns="http://schemas.openxmlformats.org/package/2006/'
            'relationships">%s<Relationship'
            ' Id="rId%d" Type="%s/styles"'
            ' Target="styles.xml"/></Relationships>'
            % (
                "".join(
                    '<Relationship Id="rId%d" Type="%s/worksheet"'
                    ' Target="worksheets/sheet%d.xml"/>'
                    % (i + 1, rid, i + 1)
                    for i in range(n)
                ),
                n + 1,
                rid,
            )
        )
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
            z.writestr("[Content_Types].xml", ct)
            z.writestr("_rels/.rels", rels)
            z.writestr("xl/workbook.xml", wb)
            z.writestr("xl/_rels/workbook.xml.rels", wbrels)
            z.writestr("xl/styles.xml", styles)
            for i, x in enumerate(sheets_xml):
                z.writestr("xl/worksheets/sheet%d.xml" % (i + 1), x)


def header_row(ws, row, labels, fills=None, height=32):
    for i, t in enumerate(labels, 1):
        ws.put(row, i, t, (fills or {}).get(i, HEAD))
    ws.heights[row] = height


def title_block(ws, title, lines=()):
    ws.put(1, 1, title, TITLE)
    for i, t in enumerate(lines, 2):
        ws.put(i, 1, t, SUB)
    ws.grid = False


def table(
    ws,
    top,
    labels,
    rows,
    widths=None,
    status_cols=(),
    center_cols=(),
    freeze=True,
    filt=True,
    fills=None,
):
    header_row(ws, top, labels, fills)
    for ri, vals in enumerate(rows, top + 1):
        for ci, v in enumerate(vals, 1):
            st = CENTER if ci in center_cols else NORM
            if ci in status_cols and v:
                st = status_sty(v) or st
            ws.put(ri, ci, v, st)
    last = top + len(rows)
    if widths:
        ws.set_widths(widths)
    if filt and rows:
        ws.filter = "A%d:%s%d" % (top, _colname(len(labels)), last)
    if freeze:
        ws.freeze = (top + 1, 1)
    return last


# === daily consolidated workbook ===
AUTO_COLS = (
    "RISKY RULES",
    "RISKY Ports",
    "PIR ISSUE",
    "Expiry",
    "Title",
    "RFC Owner",
    "Asset Owner",
    "Application",
    "RFC Application",
)
EXTRA = [
    "PIR DETAIL",
    "MERGED-RULE NOTE",
    "RFC SHEET USED",
    "ASSET OWNER FROM",
    "SOURCE FILE",
    "SOURCE ROW",
    "HA NOTE",
]
WIDTHS = {
    "change type": 11,
    "name": 26,
    "no.": 8,
    "change time": 20,
    "changed by": 14,
    "source": 34,
    "destination": 34,
    "service": 26,
    "services & applications": 26,
    "pir issue": 11,
    "risky rules": 10,
    "risky ports": 12,
    "it security": 22,
    "expiry": 14,
    "title": 30,
    "rfc owner": 28,
    "asset owner": 38,
    "asset owner from": 44,
    "application": 22,
    "rfc application": 22,
    "pir detail": 60,
    "merged-rule note": 44,
    "rfc sheet used": 22,
    "source file": 70,
    "source row": 9,
    "ha note": 34,
    "description": 30,
    "comments": 30,
    "date": 12,
    "prepared by": 16,
}
SMAX_FIELD = {
    "Title": "title",
    "RFC Owner": "rfc_owner",
    "Asset Owner": "asset_owner",
    "Application": "application",
    "Expiry": "expiry",
}


def out_layout(td, cfg):
    raw = (
        list(td.headers)
        if td.headers
        else list(cfg["layout_headers"][td.layout])
    )
    svc = role_columns(raw, cfg).get("service")
    cut = svc + 1 if svc is not None else len(raw)
    raw_low = set(h.strip().lower() for h in raw if h)
    manual = [
        "RFC Application" if (h == "Application" and "application" in raw_low) else h
        for h in cfg["manual_columns"]
    ]
    return (
        raw,
        raw[:cut]
        + manual
        + raw[cut:]
        + ["Date", "PREPARED BY"]
        + EXTRA,
        cut,
        len(manual),
    )


def write_daily(ctx, path):
    cfg = ctx.cfg
    bk = Book()
    summary = bk.sheet("Summary")
    by_tab = collections.OrderedDict((td.name, []) for td in ctx.tabs)
    for r in ctx.rules:
        by_tab[r.tab].append(r)
    for td in ctx.tabs:
        ws = bk.sheet(td.name)
        raw, headers, cut, nman = out_layout(td, cfg)
        fills = dict(
            (i, AUTOHEAD)
            for i, h in enumerate(headers, 1)
            if (cut < i <= cut + nman and h in AUTO_COLS) or h in EXTRA
        )
        header_row(ws, 1, headers, fills)
        rules = by_tab[td.name]
        for ri, r in enumerate(rules, 2):
            v = ctx.verdicts[r.uid]
            vals = [
                x.replace("_x000D_", "") if isinstance(x, str) else x
                for x in r.values
            ]
            rec = smax_record(ctx.smax, r, ctx.cfg)
            owner_text, owner_basis = ctx.owners[r.uid]
            manual = []
            for h in cfg["manual_columns"]:
                if h == "RISKY RULES":
                    manual.append("YES" if v.risky_rule else "NO")
                elif h == "RISKY Ports":
                    manual.append(", ".join(v.risky_ports))
                elif h == "PIR ISSUE":
                    manual.append(v.status)
                elif h == "Asset Owner":
                    manual.append(owner_text)
                elif h in ("RFC Application", "Application"):
                    manual.append(ctx.apps.get(r.uid, ""))
                elif h == "Expiry":
                    if rec is not None:
                        manual.append(rec.get("expiry") or "Permanent")
                    else:
                        manual.append("")
                elif rec is not None and h in SMAX_FIELD:
                    manual.append(rec[SMAX_FIELD[h]])
                else:
                    manual.append("")
            row = (
                vals[:cut]
                + manual
                + vals[cut:]
                + [ctx.report_date, ctx.operator]
            )
            detail = v.detail + (
                (" " + " ".join(v.notes)) if v.notes else ""
            )
            row += [
                detail,
                v.merged_note,
                ", ".join("RFC" + n for n in v.rfc_used),
                owner_basis,
                r.file,
                r.file_row,
                r.ha_note,
            ]
            zebra = sty(fill="F8FAFC") if (ri % 2 == 0) else NORM
            for ci, val in enumerate(row, 1):
                h = headers[ci - 1]
                st = zebra
                if h in ("PIR ISSUE", "RISKY RULES"):
                    st = status_sty(val) or zebra
                elif h == "MERGED-RULE NOTE" and val:
                    st = YELLOW
                elif h == "Change Type":
                    ct_l = clean(val).strip().lower()
                    if ct_l == "added":
                        st = sty(fill="E2EFDA", bold=True, h="center")
                    elif ct_l == "edited":
                        st = sty(fill="FFF2CC", bold=True, h="center")
                    elif ct_l in ("removed", "deleted"):
                        st = sty(fill="FCE4D6", bold=True, h="center")
                elif h == "Expiry":
                    es = expiry_status(val, ctx.report_date)
                    if es == "EXPIRED":
                        st = status_sty("YES")
                    elif es.startswith("EXPIRING SOON"):
                        st = YELLOW
                ws.put(ri, ci, val, st)
        for i, h in enumerate(headers, 1):
            ws.widths[i] = WIDTHS.get(h.strip().lower(), 16)
        ws.freeze, ws.zoom = (2, 3), 90
        if rules:
            ws.filter = "A1:%s%d" % (
                _colname(len(headers)),
                len(rules) + 1,
            )
    _summary(ctx, summary, by_tab)
    summary.fit = True
    bk.save(path)
    return path


def _summary(ctx, ws, by_tab):
    title_block(
        ws,
        "DXC Technology — Daily Firewall Change Consolidation (%s)" % ctx.report_date.strftime("%d-%b-%Y"),
        [
            "DXC Technology • Built by Ganesh A | Tool v%s | Operator: %s | Overall: %s"
            % (VERSION, ctx.operator or "(not set)", ctx.status),
            "Application & Asset Owner come from RFC sheets (with SMAX fallback); Title, RFC Owner and Expiry come from SMAX.",
        ],
    )
    all_c = collections.Counter(ctx.verdicts[r.uid].status for r in ctx.rules)
    tot_n = len(ctx.rules)
    comp_pct = ("%d%%" % int(round(100.0 * all_c["NO"] / tot_n))) if tot_n else "0%"
    exp_cnt = 0
    for r in ctx.rules:
        _rec = smax_record(ctx.smax, r, ctx.cfg)
        if _rec and expiry_status(_rec.get("expiry"), ctx.report_date) == "EXPIRED":
            exp_cnt += 1
    kpi_hdr = ["Total Rules", "Compliance %", "PIR YES", "PIR NO", "REVIEW", "Risky Rules", "Expired Temp"]
    kpi_vals = [
        tot_n,
        comp_pct,
        all_c["YES"],
        all_c["NO"],
        all_c["REVIEW"],
        sum(1 for r in ctx.rules if ctx.verdicts[r.uid].risky_rule),
        exp_cnt,
    ]
    for ci, (kh, kv) in enumerate(zip(kpi_hdr, kpi_vals), 1):
        ws.put(5, ci, kh, sty(bold=True, fill="1F3864", color="FFFFFF", h="center"))
        ksty = status_sty("YES") if (kh in ("PIR YES", "Expired Temp") and kv) else (status_sty("NO") if kh == "PIR NO" else sty(bold=True, fill="EDF3FC", h="center"))
        ws.put(6, ci, kv, ksty)

    hdr = [
        "Firewall Tab",
        "Rules",
        "Added",
        "Edited",
        "Removed",
        "Risky",
        "PIR YES",
        "PIR NO",
        "REVIEW",
        "N/A",
        "Compliance %",
    ]
    rows, tot = [], collections.Counter()
    for td in ctx.tabs:
        rs = by_tab[td.name]
        c = collections.Counter(ctx.verdicts[r.uid].status for r in rs)
        rk = sum(1 for r in rs if ctx.verdicts[r.uid].risky_rule)
        n_add = sum(1 for r in rs if r.change_type.lower() == "added")
        n_edt = sum(1 for r in rs if r.change_type.lower() == "edited")
        n_rem = sum(1 for r in rs if r.change_type.lower() in ("removed", "deleted"))
        t_pct = ("%d%%" % int(round(100.0 * c["NO"] / len(rs)))) if rs else "-"
        row = [td.name, len(rs), n_add, n_edt, n_rem, rk, c["YES"], c["NO"], c["REVIEW"], c["N/A"], t_pct]
        rows.append(row)
        for k, v in zip(hdr[1:-1], row[1:-1]):
            tot[k] += v
    rows.append(["Total"] + [tot[k] for k in hdr[1:-1]] + [comp_pct])
    last = table(
        ws,
        8,
        hdr,
        rows,
        [22, 9, 9, 9, 10, 9, 10, 10, 10, 8, 13],
        center_cols=range(2, 12),
        freeze=False,
        filt=False,
    )
    for ci in range(1, len(hdr) + 1):
        ws.restyle(last, ci, sty(bold=True, fill="D9E1F2", h="center" if ci > 1 else None))


# === audit workbook (RFC_Audit_Report) ===
IMPL = {
    "NO": "Implemented",
    "YES": "Mismatch",
    "REVIEW": "Pending Review",
    "N/A": "N/A",
}


def _approved(ctx, v, attr):
    real_attr = "ports" if attr == "port" else attr
    out = PortSet() if real_attr == "ports" else IPSet()
    for item in v.lines_used:
        if isinstance(item, tuple) and len(item) >= 2:
            rfc_num, sr_num = item[0], item[1]
            sh = ctx.sheets.get(rfc_num)
            if sh:
                for ln in sh.lines:
                    if ln.sr == sr_num:
                        out = out | getattr(ln, real_attr)
        elif hasattr(item, real_attr):
            out = out | getattr(item, real_attr)
    return out


def _unsheeted(ctx):
    by = collections.defaultdict(list)
    for r in ctx.rules:
        req = effective_rfcs(r, ctx.cfg)
        if req and not any(n in ctx.sheets for n in req):
            by[req[0]].append(r)
    return sorted(by.items())


def overall_status(ctx):
    st = collections.Counter(v.status for v in ctx.verdicts.values())
    if st["YES"]:
        return "ATTENTION REQUIRED"
    bad_checksum = any(rep.checksum_ok is False for rep in ctx.reports)
    has_err = any(sev == "ERROR" for sev, _ in ctx.warnings)
    missing_fw = bool(ctx.coverage_summary[2]) if ctx.coverage_summary[1] else False
    if not ctx.sheets or st["REVIEW"] or bad_checksum or has_err or ctx.sheet_problems or missing_fw:
        return "INCOMPLETE"
    return "PASS"




def _rfc_quality_sheet(ctx, ws):
    rq = getattr(ctx, "rfc_quality", None) or check_rfc_quality(ctx.sheets, ctx.cfg)
    rqc = rq.get("counts", {})
    title_block(
        ws,
        "Automated RFC Quality Pre-Check",
        ["Sheets checked: %d | Lines checked: %d | HIGH: %d | MEDIUM: %d | LOW: %d" % (
            rq.get("total_sheets", 0), rq.get("total_lines", 0), rqc.get("HIGH", 0), rqc.get("MEDIUM", 0), rqc.get("LOW", 0)
        )],
    )
    table(
        ws,
        4,
        ["Severity", "RFC", "Sr. No.", "Sheet / File", "Issue Type", "Detail"],
        [list(x) for x in rq.get("issues", [])],
        [12, 14, 10, 22, 28, 56],
        status_cols=(1,),
        center_cols=(1, 2, 3),
    )


def _traceability_matrix(ctx, ws):
    title_block(
        ws,
        "RFC-to-Firewall Traceability Matrix",
        ["Direct line-by-line mapping from each RFC port-sheet requirement to its implementing firewall rule(s) and verification status."],
    )
    hdr = [
        "RFC",
        "Sr. No.",
        "RFC Sheet",
        "RFC Source",
        "RFC Destination",
        "RFC Ports",
        "Direction",
        "Firewall Tab",
        "Rule Name",
        "Action",
        "Enabled",
        "Coverage Status",
        "PIR ISSUE",
        "Verification Detail",
    ]
    rows = []
    for res in getattr(ctx, "rfc_results", []) or []:
        rfc_num = res.sheet.number
        for cov in getattr(res, "coverage", []) or []:
            ln = cov.line
            dir_lbl = "Bi-directional" if ln.bidirectional else (ln.direction or "Uni-directional")
            src_txt = ln.src.summary(4) if ln.src else (ln.src_text or "")
            dst_txt = ln.dst.summary(4) if ln.dst else (ln.dst_text or "")
            prt_txt = ln.ports.fmt() if ln.ports else (ln.port_text or "")
            sr_txt = str(ln.sr) if ln.sr is not None else "-"
            if cov.rules:
                for r in cov.rules:
                    v = ctx.verdicts.get(r.uid)
                    en_txt = "Enabled" if r.enabled is True else ("Disabled" if r.enabled is False else "Unknown")
                    pir_txt = v.status if v else "REVIEW"
                    det = cov.detail + ((" | Rule: " + v.detail) if v and v.detail else "")
                    rows.append([
                        "RFC" + rfc_num,
                        sr_txt,
                        ln.sheet or "",
                        src_txt,
                        dst_txt,
                        prt_txt,
                        dir_lbl,
                        r.tab or "",
                        r.name or "",
                        r.action or "",
                        en_txt,
                        cov.status,
                        pir_txt,
                        det,
                    ])
            else:
                rows.append([
                    "RFC" + rfc_num,
                    sr_txt,
                    ln.sheet or "",
                    src_txt,
                    dst_txt,
                    prt_txt,
                    dir_lbl,
                    "(Not Implemented)",
                    "-",
                    "-",
                    "-",
                    cov.status,
                    "YES",
                    cov.detail,
                ])
    table(
        ws,
        4,
        hdr,
        rows,
        [14, 8, 14, 24, 24, 20, 14, 16, 26, 10, 10, 18, 11, 46],
        status_cols=(12, 13),
        center_cols=(1, 2, 7, 10, 11, 12, 13),
    )


def write_audit(ctx, path):
    bk = Book()
    dash = bk.sheet("Executive Dashboard")
    _impl_audit(ctx, bk.sheet("RFC Implementation Audit"))
    _mismatch(ctx, bk.sheet("Port Mismatch Report"))
    _missing(ctx, bk.sheet("Missing Implementation"))
    _dups(ctx, bk.sheet("Duplicate Rules"))
    _pir(ctx, bk.sheet("PIR Verification"))
    _unexpected(ctx, bk.sheet("Unexpected Changes"))
    _rfc_summary(ctx, bk.sheet("RFC Summary"))
    _traceability_matrix(ctx, bk.sheet("Traceability Matrix"))
    _rfc_quality_sheet(ctx, bk.sheet("RFC Quality Check"))
    _reviewer_sheet(ctx, bk.sheet("Reviewer Overrides"))
    _checks(ctx, bk.sheet("Checks"))
    _method(ctx, bk.sheet("Method"))
    _dashboard(ctx, dash)
    fw_mode = ctx.cfg.get("compliance_framework", "all")
    if fw_mode != "off":
        sc_rows, _ = compliance_evaluate(ctx, fw_mode)
        cws = bk.sheet("Compliance Mapping")
        title_block(
            cws,
            "Compliance Control Mapping (Advisory — ISO 27001 / PCI DSS / NIST)",
            ["Technical firewall rule mapping only; does not represent full organizational certification."],
        )
        table(
            cws,
            4,
            ["Framework", "Control ID", "Control Area", "Trigger Condition", "Impacted Rules", "Status", "Remediation Guidance"],
            [list(x) for x in sc_rows],
            [24, 18, 26, 30, 14, 12, 48],
            status_cols=(6,),
            center_cols=(5, 6),
        )
    for ws in bk.sheets:
        ws.fit = True
    bk.save(path)
    return path





COMPLIANCE_CONTROLS = [
    {
        "key": "change_ctrl",
        "iso": ("ISO/IEC 27001:2022", "A.8.32", "Change Management", "PIR ISSUE = YES or REVIEW", "Verify approved RFC port sheet matches implemented rule."),
        "pci": ("PCI DSS v4.0.1", "Req 1.2.2", "Formal Change Control", "PIR ISSUE = YES or REVIEW", "Ensure NSC rule changes follow formal change approval."),
        "nist": ("NIST SP 800-53 / 800-41", "CM-3", "Configuration Change Control", "PIR ISSUE = YES or REVIEW", "Validate change authorization and post-implementation review."),
    },
    {
        "key": "boundary",
        "iso": ("ISO/IEC 27001:2022", "A.8.20 / A.8.22", "Network Security & Segregation", "ANY IP, /16+ Subnet, or Risky Port", "Restrict broad CIDRs and high-risk ports (22, 3389, ANY)."),
        "pci": ("PCI DSS v4.0.1", "Req 1.2.1 / 1.3.1", "Restrict Traffic to Necessary", "ANY IP, /16+ Subnet, or Risky Port", "Enforce least-privilege inbound/outbound firewall rules."),
        "nist": ("NIST SP 800-53 / 800-41", "SC-7 / AC-4", "Boundary Protection & Flow Control", "ANY IP, /16+ Subnet, or Risky Port", "Narrow source/destination scope and block risky services."),
    },
    {
        "key": "recert",
        "iso": ("ISO/IEC 27001:2022", "A.5.18", "Access Rights Review", "Expired Temp Access or Disabled Rule", "Decommission expired temporary rules and stale disabled entries."),
        "pci": ("PCI DSS v4.0.1", "Req 1.2.7", "Periodic Rule-Set Review", "Expired Temp Access or Disabled Rule", "Review and remove expired or unneeded NSC rules."),
        "nist": ("NIST SP 800-53 / 800-41", "CM-7", "Least Functionality", "Expired Temp Access or Disabled Rule", "Remove expired temporary firewall exceptions promptly."),
    },
    {
        "key": "doc_owner",
        "iso": ("ISO/IEC 27001:2022", "A.8.15", "Traceability & Logging", "Blank Description or Missing Asset Owner", "Record ticket reference, business owner, and justification."),
        "pci": ("PCI DSS v4.0.1", "Req 1.2.5 / 1.2.6", "Business Justification & Owner", "Blank Description or Missing Asset Owner", "Document business justification, expiry, and owner per rule."),
        "nist": ("NIST SP 800-53 / 800-41", "CM-2 / AU-2", "Baseline & Audit Traceability", "Blank Description or Missing Asset Owner", "Ensure every rule carries complete metadata and ownership."),
    },
]


def compliance_evaluate(ctx, fw_mode="all"):
    mode = (fw_mode or "all").strip().lower()
    if mode == "off":
        return [], {}
    active_fws = (
        ("iso", "pci", "nist")
        if mode == "all"
        else ((mode,) if mode in ("iso", "pci", "nist") else ("iso", "pci", "nist"))
    )
    hits = {c["key"]: [] for c in COMPLIANCE_CONTROLS}
    rule_refs = {}

    for r in ctx.rules:
        v = ctx.verdicts[r.uid]
        rec = smax_record(ctx.smax, r, ctx.cfg)
        exp_val = (rec.get("expiry") or "") if rec is not None else ""
        is_exp = expiry_status(exp_val, ctx.report_date) == "EXPIRED"
        owner_txt = ctx.owners.get(r.uid, ("", ""))[0]

        r_keys = []
        if v.status in ("YES", "REVIEW"):
            hits["change_ctrl"].append(r)
            r_keys.append("change_ctrl")
        if v.risky_rule:
            hits["boundary"].append(r)
            r_keys.append("boundary")
        if is_exp or (r.enabled is False):
            hits["recert"].append(r)
            r_keys.append("recert")
        if (not r.description.strip()) or (not owner_txt.strip()):
            hits["doc_owner"].append(r)
            r_keys.append("doc_owner")

        refs = []
        for k in r_keys:
            cdef = next(x for x in COMPLIANCE_CONTROLS if x["key"] == k)
            for fk in active_fws:
                refs.append("%s %s" % (fk.upper(), cdef[fk][1]))
        rule_refs[r.uid] = ", ".join(refs)

    scorecard = []
    for cdef in COMPLIANCE_CONTROLS:
        cnt = len(hits[cdef["key"]])
        if cnt == 0:
            c_stat = "PASS"
        elif cdef["key"] in ("change_ctrl", "boundary", "recert"):
            c_stat = "FAIL"
        else:
            c_stat = "REVIEW"
        for fk in active_fws:
            fw_name, cid, carea, trig, guide = cdef[fk]
            scorecard.append((fw_name, cid, carea, trig, cnt, c_stat, guide))
    return scorecard, rule_refs




def compliance_hits_map(ctx, fw_mode="all"):
    mode = (fw_mode or "all").strip().lower()
    if mode == "off":
        return {}, {}
    active_fws = (
        ("iso", "pci", "nist")
        if mode == "all"
        else ((mode,) if mode in ("iso", "pci", "nist") else ("iso", "pci", "nist"))
    )
    by_cid = collections.defaultdict(list)
    rule_actions = {}
    for r in ctx.rules:
        v = ctx.verdicts[r.uid]
        rec = smax_record(ctx.smax, r, ctx.cfg)
        exp_val = (rec.get("expiry") or "") if rec is not None else ""
        is_exp = expiry_status(exp_val, ctx.report_date) == "EXPIRED"
        owner_txt = ctx.owners.get(r.uid, ("", ""))[0]

        r_keys, acts = [], []
        if v.status in ("YES", "REVIEW"):
            r_keys.append("change_ctrl")
            acts.append("Verify RFC port sheet vs implemented rule")
        if v.risky_rule:
            r_keys.append("boundary")
            acts.append("Restrict ANY / large CIDR or risky ports")
        if is_exp or (r.enabled is False):
            r_keys.append("recert")
            acts.append("Decommission expired / disabled rule")
        if (not r.description.strip()) or (not owner_txt.strip()):
            r_keys.append("doc_owner")
            acts.append("Update missing Description / Asset Owner")

        rule_actions[r.uid] = "; ".join(acts)
        for k in r_keys:
            cdef = next(x for x in COMPLIANCE_CONTROLS if x["key"] == k)
            for fk in active_fws:
                cid = cdef[fk][1]
                by_cid[(cdef[fk][0], cid)].append(r)
    return by_cid, rule_actions


def export_compliance_xlsx(ctx, path, fw_mode="all"):
    scorecard, rule_refs = compliance_evaluate(ctx, fw_mode)
    bk = Book()
    ws1 = bk.sheet("Control Scorecard")
    title_block(
        ws1,
        "DXC Technology — Compliance Control Mapping (Advisory)",
        [
            "DXC Technology • Built by Ganesh A | Report Date: %s | Mode: %s | Advisory Technical Control Mapping"
            % (ctx.report_date.strftime("%d-%b-%Y"), fw_mode.upper()),
        ],
    )
    table(
        ws1,
        4,
        ["Framework", "Control ID", "Control Area", "Trigger Condition", "Impacted Rules", "Status", "Remediation Guidance"],
        [list(r) for r in scorecard],
        [24, 18, 26, 30, 14, 12, 48],
        status_cols=(6,),
        center_cols=(5, 6),
    )
    ws1.fit = True

    ws2 = bk.sheet("Impacted Rules")
    title_block(
        ws2,
        "Rules Triggering Mapped Compliance Controls",
        ["Shows only rules with 1 or more mapped control findings."],
    )
    imp_rows = []
    for r in ctx.rules:
        cref = rule_refs.get(r.uid, "")
        if not cref:
            continue
        v = ctx.verdicts[r.uid]
        imp_rows.append([
            r.tab,
            r.name,
            ", ".join("RFC" + n for n in r.chain),
            v.status,
            ", ".join(v.risky_ports),
            cref,
            v.detail,
        ])
    table(
        ws2,
        4,
        ["Firewall Tab", "Rule Name", "RFC Match", "PIR ISSUE", "Risky", "Mapped Control Ref", "Detail"],
        imp_rows,
        [14, 24, 18, 12, 16, 40, 44],
        status_cols=(4,),
        center_cols=(4,),
    )
    ws2.fit = True
    bk.save(path)
    return path




def export_compliance_html(ctx, path, fw_mode="all"):
    import html
    scorecard, rule_refs = compliance_evaluate(ctx, fw_mode)
    _, rule_actions = compliance_hits_map(ctx, fw_mode)
    tot_c = len(scorecard)
    pass_c = sum(1 for r in scorecard if r[5] == "PASS")
    fail_c = sum(1 for r in scorecard if r[5] == "FAIL")
    score_pct = int(round(100.0 * pass_c / tot_c)) if tot_c else 0
    sc_rows_html = "".join(
        "<tr><td>%s</td><td><b>%s</b></td><td>%s</td><td>%s</td><td style=\"text-align:center\">%s</td>"
        "<td><span class=\"badge %s\">%s</span></td><td>%s</td></tr>"
        % (
            html.escape(str(r[0])), html.escape(str(r[1])), html.escape(str(r[2])),
            html.escape(str(r[3])), r[4],
            "b-no" if r[5] == "PASS" else ("b-yes" if r[5] == "FAIL" else "b-rev"),
            html.escape(str(r[5])), html.escape(str(r[6])),
        )
        for r in scorecard
    )
    imp_html = []
    for r in ctx.rules:
        cref = rule_refs.get(r.uid, "")
        if not cref:
            continue
        v = ctx.verdicts[r.uid]
        imp_html.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (
                html.escape(r.tab), html.escape(r.name),
                html.escape(", ".join("RFC" + n for n in r.chain)),
                html.escape(v.status), html.escape(cref),
                html.escape(rule_actions.get(r.uid, "")), html.escape(ctx.owners[r.uid][0]),
            )
        )
    body_html = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>DXC Compliance Brief</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;background:#F0F4FA;color:#0B1930;margin:0;padding:24px;}
.hdr{background:#0B1930;color:#fff;padding:20px 26px;border-radius:10px 10px 0 0;border-bottom:5px solid #FF6B35;}
.hdr h1{margin:0;font-size:21px;}.hdr p{margin:6px 0 0;color:#93C5FD;font-size:13px;}
.card{background:#fff;padding:20px 26px;border-radius:0 0 10px 10px;box-shadow:0 4px 16px rgba(11,25,48,.08);}
.kpis{display:flex;gap:12px;margin:14px 0 20px;flex-wrap:wrap;}
.kpi{flex:1;min-width:140px;background:#F4F8FE;border-top:4px solid #2563EB;border-radius:6px;padding:10px 14px;}
.kpi .v{font-size:24px;font-weight:700;}.kpi .l{font-size:11px;color:#475569;text-transform:uppercase;}
table{width:100%%;border-collapse:collapse;font-size:12px;margin-top:10px;margin-bottom:20px;}
th{background:#1E3A8A;color:#fff;padding:8px;text-align:left;}
td{padding:7px 8px;border-bottom:1px solid #E2E8F0;vertical-align:top;}
.badge{padding:2px 8px;border-radius:4px;font-weight:700;font-size:11px;}
.b-yes{background:#FEE2E2;color:#B91C1C;}.b-no{background:#DCFCE7;color:#15803D;}.b-rev{background:#FEF3C7;color:#B45309;}
.foot{margin-top:16px;font-size:11px;color:#64748B;}
</style></head><body>
<div class="hdr"><h1>DXC Technology — Compliance Control Mapping Brief (Advisory)</h1>
<p>Report Date: %s &nbsp;|&nbsp; Framework Mode: %s &nbsp;|&nbsp; Operator: %s</p></div>
<div class="card">
<div class="kpis">
<div class="kpi"><div class="l">Controls Evaluated</div><div class="v">%d</div></div>
<div class="kpi" style="border-color:#16A34A"><div class="l">Passing Controls</div><div class="v" style="color:#16A34A">%d</div></div>
<div class="kpi" style="border-color:#DC2626"><div class="l">Failed Controls</div><div class="v" style="color:#DC2626">%d</div></div>
<div class="kpi" style="border-color:#FF6B35"><div class="l">Control Score</div><div class="v" style="color:#FF6B35">%d%%</div></div>
</div>
<h3>Control Scorecard</h3>
<table><tr><th>Framework</th><th>Control ID</th><th>Control Area</th><th>Trigger</th><th>Impacted</th><th>Status</th><th>Guidance</th></tr>%s</table>
<h3>Impacted Rules (%d)</h3>
<table><tr><th>Tab</th><th>Rule Name</th><th>RFC</th><th>PIR</th><th>Mapped Controls</th><th>Recommended Action</th><th>Asset Owner</th></tr>%s</table>
<div class="foot">DXC Technology • Built by Ganesh A &nbsp;|&nbsp; Advisory technical control mapping only; does not replace full organizational certification.</div>
</div></body></html>""" % (
        html.escape(ctx.report_date.strftime("%d-%b-%Y")),
        html.escape(fw_mode.upper()),
        html.escape(ctx.operator or "Not Set"),
        tot_c, pass_c, fail_c, score_pct,
        sc_rows_html, len(imp_html), "".join(imp_html),
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(body_html)
    return path


def export_compliance_json(ctx, path, fw_mode="all"):
    scorecard, rule_refs = compliance_evaluate(ctx, fw_mode)
    _, rule_actions = compliance_hits_map(ctx, fw_mode)
    payload = {
        "tool": "PolicyPulse — DXC Firewall Change Audit Console",
        "version": VERSION,
        "config_hash": ctx.config_hash,
        "report_date": ctx.report_date.strftime("%Y-%m-%d"),
        "operator": ctx.operator,
        "framework_mode": fw_mode,
        "advisory_note": "Technical firewall rule mapping only.",
        "audit_scope_note": "PIR ISSUE = NO indicates rule configuration matches the RFC port sheet; live-traffic PIR evidence is not independently assessed.",
        "firewall_coverage": {
            "received": ctx.coverage_summary[0],
            "expected": ctx.coverage_summary[1],
            "missing_tabs": ctx.coverage_summary[2],
        },
        "report_windows": ctx.report_windows,
        "chain_of_custody": {
            "inputs": ctx.input_custody,
            "outputs": ctx.output_custody,
        },
        "scorecard": [
            {
                "framework": r[0], "control_id": r[1], "control_area": r[2],
                "trigger": r[3], "impacted_rules": r[4], "status": r[5], "guidance": r[6],
            }
            for r in scorecard
        ],
        "impacted_rules": [
            {
                "tab": r.tab, "rule_name": r.name,
                "rfcs": ["RFC" + n for n in r.chain],
                "source": r.src.summary(5) if r.src else "",
                "destination": r.dst.summary(5) if r.dst else "",
                "service": r.ports.fmt() or ", ".join(r.svc_tokens),
                "pir_issue": ctx.verdicts[r.uid].status,
                "risky_ports": ctx.verdicts[r.uid].risky_ports,
                "asset_owner": ctx.owners[r.uid][0],
                "mapped_controls": rule_refs[r.uid],
                "recommended_action": rule_actions.get(r.uid, ""),
            }
            for r in ctx.rules if rule_refs.get(r.uid)
        ],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)
    return path




def export_expiry_cleanup_xlsx(ctx, path):
    by_owner = collections.defaultdict(list)
    detail_rows = []
    for r in ctx.rules:
        rec = smax_record(ctx.smax, r, ctx.cfg)
        if rec is None:
            continue
        exp_val = rec.get("expiry") or ""
        est = expiry_status(exp_val, ctx.report_date)
        if not (est == "EXPIRED" or est.startswith("EXPIRING SOON")):
            continue
        owner = (rec.get("rfc_owner") or "").strip() or ctx.owners.get(r.uid, ("", ""))[0] or "(Unassigned)"
        exp_str = exp_val.strftime("%d-%b-%Y") if isinstance(exp_val, (datetime.date, datetime.datetime)) else clean(exp_val)
        rfcs = ", ".join("RFC" + n for n in r.chain)
        by_owner[owner].append((est, r.tab, rfcs))
        detail_rows.append((
            0 if est == "EXPIRED" else 1,
            owner.lower(),
            [
                owner,
                est,
                exp_str,
                r.tab,
                r.name,
                rfcs,
                r.src.summary(3) if r.src else "",
                r.dst.summary(3) if r.dst else "",
                r.ports.fmt() or ", ".join(r.svc_tokens),
                ctx.owners.get(r.uid, ("", ""))[0],
                clean(rec.get("title") or ""),
            ],
        ))
    detail_rows.sort(key=lambda x: (x[0], x[1]))
    sum_rows = []
    for owner, items in sorted(by_owner.items(), key=lambda kv: (-sum(1 for e, _, _ in kv[1] if e == "EXPIRED"), kv[0].lower())):
        n_exp = sum(1 for e, _, _ in items if e == "EXPIRED")
        n_soon = len(items) - n_exp
        rfcs = ", ".join(sorted(set(rf for _, _, rf in items if rf)))
        tabs = ", ".join(sorted(set(tb for _, tb, _ in items if tb)))
        sum_rows.append([owner, n_exp, n_soon, len(items), rfcs, tabs])

    bk = Book()
    ws1 = bk.sheet("Owner Summary")
    title_block(
        ws1,
        "DXC Technology — Owner-Grouped Expiry & Cleanup Summary",
        [
            "DXC Technology • Built by Ganesh A | Report Date: %s | Expired / Expiring Soon Temporary Rules"
            % ctx.report_date.strftime("%d-%b-%Y"),
        ],
    )
    table(
        ws1,
        4,
        ["RFC Owner", "Expired", "Expiring Soon", "Total Action Needed", "Affected RFCs", "Firewall Tabs"],
        sum_rows or [["(No expired or expiring temporary rules found)", 0, 0, 0, "", ""]],
        [30, 12, 14, 18, 34, 28],
        center_cols=(2, 3, 4),
    )
    ws1.fit = True

    ws2 = bk.sheet("Cleanup Rule Detail")
    title_block(
        ws2,
        "Expired & Expiring Temporary Rules — Detail for Decommissioning",
        ["Sorted with EXPIRED rules first, grouped by RFC Owner."],
    )
    table(
        ws2,
        4,
        ["RFC Owner", "Expiry Status", "Expiry Date", "Firewall Tab", "Rule Name", "RFC Match", "Source", "Destination", "Service", "Asset Owner", "SMAX Title"],
        [x[2] for x in detail_rows] or [["(None)", "", "", "", "", "", "", "", "", "", ""]],
        [28, 20, 14, 14, 24, 16, 26, 26, 20, 22, 32],
        center_cols=(2, 3),
    )
    for ri, (_, _, row_vals) in enumerate(detail_rows, 5):
        ws2.restyle(ri, 2, status_sty("YES") if row_vals[1] == "EXPIRED" else YELLOW)
    ws2.fit = True
    bk.save(path)
    return path


def export_html_summary(ctx, path):
    st = collections.Counter(ctx.verdicts[r.uid].status for r in ctx.rules)
    risky_n = sum(1 for r in ctx.rules if ctx.verdicts[r.uid].risky_rule)
    exp_n = 0
    for r in ctx.rules:
        rec = smax_record(ctx.smax, r, ctx.cfg)
        if rec and expiry_status(rec.get("expiry"), ctx.report_date) == "EXPIRED":
            exp_n += 1
    by_fw = collections.OrderedDict((td.name, []) for td in ctx.tabs)
    for r in ctx.rules:
        by_fw[r.tab].append(r)
    fw_rows_html = []
    for fname, frs in by_fw.items():
        if not frs:
            continue
        fs = collections.Counter(ctx.verdicts[x.uid].status for x in frs)
        frsk = sum(1 for x in frs if ctx.verdicts[x.uid].risky_rule)
        fw_rows_html.append(
            "<tr><td><b>%s</b></td><td>%d</td><td style='color:#9C0006;font-weight:bold'>%d</td>"
            "<td style='color:#006100;font-weight:bold'>%d</td><td>%d</td><td>%d</td></tr>"
            % (_xesc(fname), len(frs), fs["YES"], fs["NO"], fs["REVIEW"], frsk)
        )
    exc_rows = []
    for r in ctx.rules:
        v = ctx.verdicts[r.uid]
        if v.status in ("YES", "REVIEW"):
            exc_rows.append(
                "<tr><td>%s</td><td>%s</td><td>%s</td><td><b>%s</b></td><td>%s</td><td>%s</td></tr>"
                % (
                    _xesc(r.tab),
                    _xesc(r.name),
                    _xesc(", ".join("RFC" + n for n in r.chain)),
                    _xesc(v.status),
                    _xesc(", ".join(v.risky_ports)),
                    _xesc(v.detail),
                )
            )
    html = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>DXC Technology - Firewall Audit Executive Summary</title>
<style>
  body { font-family: Arial, sans-serif; background: #EDF3FC; color: #0F2547; margin: 0; padding: 24px; }
  .wrap { max-width: 1080px; margin: auto; background: #FFFFFF; border-radius: 10px; overflow: hidden; box-shadow: 0 4px 18px rgba(15,37,71,0.12); }
  .hdr { background: #0F2547; color: #FFFFFF; padding: 20px 28px; border-bottom: 6px solid #FF6B35; }
  .hdr h1 { margin: 0 0 4px 0; font-size: 22px; }
  .hdr p { margin: 0; color: #D8E6FB; font-size: 13px; }
  .kpis { display: flex; gap: 12px; padding: 20px 28px; flex-wrap: wrap; }
  .kpi { flex: 1; min-width: 140px; padding: 14px; border-radius: 8px; border: 1px solid #D8E6FB; }
  .kpi .lbl { font-size: 11px; font-weight: bold; text-transform: uppercase; }
  .kpi .val { font-size: 26px; font-weight: bold; margin-top: 4px; }
  .sec { padding: 8px 28px 24px 28px; }
  h2 { font-size: 16px; color: #1E40AF; border-bottom: 2px solid #D8E6FB; padding-bottom: 6px; }
  table { width: 100%%; border-collapse: collapse; font-size: 13px; margin-top: 10px; }
  th { background: #1E40AF; color: #FFFFFF; text-align: left; padding: 8px 10px; }
  td { border-bottom: 1px solid #E5E7EB; padding: 8px 10px; vertical-align: top; }
  .ftr { background: #0F2547; color: #D8E6FB; font-size: 12px; padding: 12px 28px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <h1>DXC Technology — Firewall Change Audit Executive Summary</h1>
    <p>Report Date: %s &nbsp;|&nbsp; Operator: %s &nbsp;|&nbsp; Overall Status: <b>%s</b></p>
  </div>
  <div class="kpis">
    <div class="kpi" style="background:#DCEAFE;color:#1E40AF;"><div class="lbl">Rules Audited</div><div class="val">%d</div></div>
    <div class="kpi" style="background:#FFC7CE;color:#9C0006;"><div class="lbl">PIR ISSUE = YES</div><div class="val">%d</div></div>
    <div class="kpi" style="background:#C6EFCE;color:#006100;"><div class="lbl">PIR ISSUE = NO</div><div class="val">%d</div></div>
    <div class="kpi" style="background:#FFEB9C;color:#9C5700;"><div class="lbl">REVIEW</div><div class="val">%d</div></div>
    <div class="kpi" style="background:#FCE4D6;color:#9C0006;"><div class="lbl">Risky / Expired</div><div class="val">%d / %d</div></div>
  </div>
  <div class="sec">
    <h2>Per-Firewall Breakdown</h2>
    <table><tr><th>Firewall Tab</th><th>Rules</th><th>PIR YES</th><th>PIR NO</th><th>REVIEW</th><th>Risky</th></tr>%s</table>
  </div>
  <div class="sec">
    <h2>Exceptions &amp; Items Requiring Review (%d)</h2>
    <table><tr><th>Tab</th><th>Rule Name</th><th>RFC</th><th>PIR ISSUE</th><th>Risky</th><th>Detail</th></tr>%s</table>
  </div>
  <div class="ftr">DXC Technology &bull; Built by Ganesh A &nbsp;|&nbsp; Offline Firewall Change Audit Tool v%s</div>
</div>
</body>
</html>""" % (
        ctx.report_date.strftime("%d-%b-%Y"),
        _xesc(ctx.operator or "(not set)"),
        _xesc(ctx.status),
        len(ctx.rules),
        st["YES"],
        st["NO"],
        st["REVIEW"],
        risky_n,
        exp_n,
        "".join(fw_rows_html),
        len(exc_rows),
        "".join(exc_rows) or "<tr><td colspan='6'>No exceptions found.</td></tr>",
        VERSION,
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path


def _rfcs(nums):
    return ", ".join("RFC" + n for n in nums)


def _impl_audit(ctx, ws):
    title_block(
        ws, "RFC Implementation Audit — Rule-Level Verification"
    )
    hdr = [
        "Tab",
        "Row in tab",
        "Firewall",
        "Row in file",
        "Change type",
        "Rule name",
        "RFC number(s)",
        "RFC sheet used",
        "Rule source",
        "Rule destination",
        "Services (as exported)",
        "Ports resolved",
        "Implementation status",
        "PIR ISSUE",
        "PIR Root Cause",
        "Risk Score",
        "Reason / detail",
        "Merged-rule note",
        "RFC lines matched",
        "Source file (AlgoSec)",
        "Tool verdict (before review)",
        "Confidence",
        "Confidence notes",
        "Override reason",
        "Override comment",
        "Reviewed / approved by",
    ]
    rows = []
    for r in ctx.rules:
        v = ctx.verdicts[r.uid]
        ov = v.override or {}
        rows.append(
            [
                r.tab,
                r.tab_row,
                r.cons.report.device,
                r.file_row,
                r.change_type,
                r.name,
                _rfcs(r.chain),
                _rfcs(v.rfc_used),
                r.src.summary(5) if r.src else "",
                r.dst.summary(5) if r.dst else "",
                ", ".join(r.svc_tokens),
                r.ports.fmt(),
                IMPL[v.status],
                v.status,
                v.pir_cause or classify_pir_cause(v, r),
                "%d (%s)" % (getattr(v, "risk_score", 0), getattr(v, "risk_tier", "Low")),
                v.detail
                + ((" " + " ".join(v.notes)) if v.notes else ""),
                v.merged_note,
                fmt_lines(v.lines_used),
                r.file,
                v.tool_status or v.status,
                v.confidence,
                v.confidence_why,
                ov.get("reason", ""),
                ov.get("comment", ""),
                " / ".join(x for x in (ov.get("by", ""), ov.get("approved_by", "")) if x),
            ]
        )
    table(
        ws,
        3,
        hdr,
        rows,
        [
            10,
            8,
            22,
            8,
            9,
            26,
            22,
            20,
            34,
            34,
            28,
            26,
            20,
            10,
            60,
            44,
            28,
            70,
            14,
            12,
            50,
            30,
            40,
            24,
        ],
        status_cols=(13, 14, 19),
        center_cols=(1, 2, 4, 5),
    )


def _mismatch(ctx, ws):
    title_block(
        ws,
        "Port mismatch report: what in each rule is not approved by"
        " its RFC",
        [
            "One row per mismatching item. Informational rows (merged"
            " rules) do not change PIR ISSUE."
        ],
    )
    hdr = [
        "Tab",
        "Row in tab",
        "Rule name",
        "RFC",
        "Category",
        "Dimension",
        "In the rule but not approved",
        "What the RFC lines approve",
        "RFC lines compared",
        "Reason",
    ]
    rows = []
    for r in ctx.rules:
        v = ctx.verdicts[r.uid]
        base = [r.tab, r.tab_row, r.name, _rfcs(v.rfc_used)]
        lines = (
            fmt_lines(v.lines_used)
            or "no line shares a port with the rule"
        )
        if v.status == "YES":
            if v.ex_src:
                rows.append(
                    base
                    + [
                        "Mismatch",
                        "Source",
                        v.ex_src.summary(8),
                        _approved(ctx, v, "src").summary(8),
                        lines,
                        (
                            "Source address not requested for these"
                            " ports in the RFC."
                        ),
                    ]
                )
            if v.ex_dst:
                rows.append(
                    base
                    + [
                        "Mismatch",
                        "Destination",
                        v.ex_dst.summary(8),
                        _approved(ctx, v, "dst").summary(8),
                        lines,
                        (
                            "Destination address not requested for"
                            " these ports in the RFC."
                        ),
                    ]
                )
            if v.ex_ports:
                rows.append(
                    base
                    + [
                        "Mismatch",
                        "Port / service",
                        (
                            "ANY (all ports)"
                            if r.any_service
                            else v.ex_ports.fmt()
                        ),
                        _approved(ctx, v, "port").fmt() or "(none)",
                        lines,
                        "Port or service not requested in the RFC.",
                    ]
                )
            if not (v.ex_src or v.ex_dst or v.ex_ports):
                rows.append(
                    base
                    + [
                        "Mismatch",
                        "Merged rule",
                        v.merged_note,
                        "",
                        lines,
                        v.detail,
                    ]
                )
        elif v.merged_note:
            rows.append(
                base
                + [
                    "Informational",
                    "Merged rule",
                    v.merged_note,
                    "",
                    lines,
                    (
                        "Each source, destination and port is approved,"
                        " but together the rule allows combinations no"
                        " single RFC line approves."
                    ),
                ]
            )
    table(
        ws,
        4,
        hdr,
        rows,
        [10, 8, 26, 18, 13, 14, 46, 46, 30, 50],
        center_cols=(1, 2, 5),
    )
    for ri in range(5, 5 + len(rows)):
        ws.restyle(
            ri,
            5,
            status_sty(
                "YES" if ws.val(ri, 5) == "Mismatch" else "REVIEW"
            ),
        )


def _missing(ctx, ws):
    title_block(
        ws,
        "Missing implementation: RFC lines not (fully) found in the"
        " rules provided",
        [
            "Judged only on the AlgoSec reports supplied. A line may be"
            " implemented on another day or firewall."
        ],
    )
    hdr = [
        "RFC",
        "RFC sheet file",
        "Sr. No.",
        "Row in RFC sheet",
        "Source IPs",
        "Destination IPs",
        "Ports",
        "Status",
        "What is missing",
        "Rules carrying this RFC (tab, row)",
    ]
    rows = []
    for res in ctx.rfc_results:
        carry = ", ".join(
            "%s r%s" % (r.tab, r.tab_row)
            for r in res.rules
            if not r.removed
        )
        for c in res.coverage:
            if c.status != "Covered":
                ln = c.line
                rows.append(
                    [
                        "RFC" + res.number,
                        res.sheet.filename,
                        ln.sr,
                        ln.row,
                        ln.src.summary(6),
                        ln.dst.summary(6),
                        ln.ports.fmt(),
                        c.status,
                        c.detail,
                        carry or "(none)",
                    ]
                )
    table(
        ws,
        4,
        hdr,
        rows,
        [14, 22, 7, 9, 38, 38, 22, 16, 56, 34],
        status_cols=(8,),
        center_cols=(1, 3, 4),
    )


def _dups(ctx, ws):
    title_block(
        ws,
        "Duplicate rules: same tab, same source, destination, service,"
        " action and zones",
    )
    hdr = [
        "Group",
        "Tab",
        "Row in tab",
        "Rule name",
        "Change type",
        "RFC number(s)",
        "Source",
        "Destination",
        "Services",
        "Action",
        "Note",
    ]
    rows = []
    for gi, g in enumerate(ctx.duplicates, 1):
        for r in g:
            rows.append(
                [
                    "D%d" % gi,
                    r.tab,
                    r.tab_row,
                    r.name,
                    r.change_type,
                    _rfcs(r.chain),
                    r.src.summary(4),
                    r.dst.summary(4),
                    r.ports.fmt(),
                    r.action,
                    "Same flow appears %d times in this tab." % len(g),
                ]
            )
    table(
        ws,
        3,
        hdr,
        rows,
        [8, 10, 8, 28, 10, 24, 36, 36, 26, 9, 34],
        center_cols=(1, 2, 3, 5),
    )
    if not rows:
        ws.put(5, 1, "No duplicate rules found.", SUB)


def _pir(ctx, ws):
    title_block(
        ws,
        "Post-Implementation Review (PIR) Verification Summary",
        [
            "Verified = every RFC line is implemented and no rule"
            " deviates. The configuration check cannot prove"
            " post-implementation testing; that evidence is not in the"
            " inputs."
        ],
    )
    hdr = [
        "RFC",
        "RFC sheet file",
        "RFC date",
        "Lines",
        "Lines covered",
        "Rules carrying RFC",
        "PIR YES",
        "PIR NO",
        "REVIEW",
        "Implementation status",
        "PIR status",
        "Notes",
    ]
    rows = []
    for res in ctx.rfc_results:
        covered = sum(1 for c in res.coverage if c.status == "Covered")
        rows.append(
            [
                "RFC" + res.number,
                res.sheet.filename,
                res.sheet.date,
                len(res.coverage),
                covered,
                len(res.rules),
                res.counts["YES"],
                res.counts["NO"],
                res.counts["REVIEW"],
                res.impl,
                res.pir,
                " ".join(list(res.notes) + list(res.sheet.warnings)),
            ]
        )
    for n, rs in _unsheeted(ctx):
        rows.append(
            [
                "RFC" + n,
                "(not provided)",
                None,
                "",
                "",
                len(rs),
                "",
                "",
                len(rs),
                "Unable to Verify",
                "PIR Evidence Missing",
                "Port sheet for this RFC is needed. Used by: "
                + ", ".join(
                    "%s r%s" % (r.tab, r.tab_row) for r in rs[:8]
                )
                + (" ..." if len(rs) > 8 else ""),
            ]
        )
    table(
        ws,
        4,
        hdr,
        rows,
        [14, 24, 12, 7, 9, 10, 8, 8, 8, 22, 22, 60],
        status_cols=(10, 11),
        center_cols=(1, 3, 4, 5, 6, 7, 8, 9),
    )


def _unexpected(ctx, ws):
    title_block(
        ws,
        "Unexpected Changes — Untraceable or Out-of-Scope Rules",
        [
            "Changes with no traceable RFC, rules unrelated to their"
            " RFC, and changes this tool does not audit."
        ],
    )
    hdr = [
        "Category",
        "Tab / file",
        "Row",
        "Rule name",
        "Change type",
        "Changed by",
        "Change time",
        "Why it is listed",
    ]
    rows = []
    for r, cat, why in ctx.unexpected:
        cb = ""
        for h, val in zip(ctx.tab_headers.get(r.tab, []), r.values):
            if h.strip().lower() == "changed by":
                cb = str(val or "").strip()
        rows.append(
            [
                cat,
                r.tab,
                r.tab_row,
                r.name,
                r.change_type,
                cb,
                r.time_text,
                why,
            ]
        )
    for rep in ctx.reports:
        extra = []
        for key, label in (
            ("nat", "NAT rule change(s)"),
            ("objects", "policy-object change(s)"),
            ("topology", "topology change(s)"),
            ("risks", "risk entry(ies)"),
        ):
            if rep.counts.get(key):
                extra.append("%d %s" % (rep.counts[key], label))
        if extra:
            rows.append(
                [
                    "Not audited",
                    rep.filename,
                    "",
                    "",
                    "",
                    "",
                    "",
                    "Report also lists "
                    + ", ".join(extra)
                    + ". These are outside the RFC port-sheet check;"
                    " review them in the AlgoSec report.",
                ]
            )
    table(
        ws,
        4,
        hdr,
        rows,
        [16, 30, 7, 28, 10, 14, 20, 70],
        center_cols=(3, 5),
    )
    for ri in range(5, 5 + len(rows)):
        ws.restyle(
            ri,
            1,
            status_sty(
                "YES"
                if ws.val(ri, 1) in ("No RFC number", "Not in the RFC")
                else "REVIEW"
            ),
        )


def _rfc_summary(ctx, ws):
    title_block(
        ws,
        "RFC summary: every RFC number seen in the rules or supplied as"
        " a port sheet",
    )
    hdr = [
        "RFC",
        "Port sheet provided",
        "Port sheet file",
        "Rules carrying RFC",
        "Tabs",
        "PIR YES",
        "PIR NO",
        "REVIEW",
        "Implementation status",
        "PIR status",
    ]
    by = collections.OrderedDict()
    for r in ctx.rules:
        for n in r.chain:
            by.setdefault(n, []).append(r)
    res = dict((x.number, x) for x in ctx.rfc_results)
    for n in ctx.sheets:
        by.setdefault(n, [])
    rows = []
    for n in sorted(by):
        rs = by[n]
        st = collections.Counter(ctx.verdicts[r.uid].status for r in rs)
        x = res.get(n)
        rows.append(
            [
                "RFC" + n,
                "Yes" if x else "No",
                x.sheet.filename if x else "",
                len(rs),
                ", ".join(sorted(set(r.tab for r in rs))),
                st["YES"],
                st["NO"],
                st["REVIEW"],
                x.impl if x else "Unable to Verify",
                x.pir if x else "PIR Evidence Missing",
            ]
        )
    table(
        ws,
        3,
        hdr,
        rows,
        [14, 10, 24, 10, 26, 8, 8, 8, 22, 22],
        status_cols=(9, 10),
        center_cols=(1, 2, 4, 6, 7, 8),
    )


def _checks(ctx, ws):
    title_block(ws, "Data Integrity & Input Verification Checks")
    r = 3
    ws.put(r, 1, "AlgoSec reports", BOLD)
    hdr = [
        "File",
        "Device",
        "Layout",
        "Rules",
        "NAT rows",
        "Object changes",
        "Topology",
        "Risks",
        "GENERAL total",
        "Rows counted",
        "Checksum",
    ]
    rows = [
        [
            rep.filename,
            rep.device,
            rep.layout,
            len(rep.rows),
            len(rep.nat_rows),
            rep.counts.get("objects", 0),
            rep.counts.get("topology", 0),
            rep.counts.get("risks", 0),
            rep.declared_total,
            rep.counts.get("computed_total"),
            (
                "OK"
                if rep.checksum_ok
                else ("MISMATCH" if rep.checksum_ok is False else "n/a")
            ),
        ]
        for rep in ctx.reports
    ]
    r = (
        table(
            ws,
            r + 1,
            hdr,
            rows,
            [46, 26, 9, 9, 10, 14, 10, 8, 14, 13, 12],
            status_cols=(11,),
            center_cols=range(3, 12),
            freeze=False,
            filt=False,
        )
        + 2
    )
    ws.put(r, 1, "Consolidation (HA rule)", BOLD)
    rows = [
        [
            td.name,
            ", ".join(rep.device for rep in td.reports) or "(no file)",
            len(td.rows),
            td.ha_stats["mirrors_dropped"],
            td.ha_stats["kept_differs"],
            td.ha_stats["kept_only_partner"],
        ]
        for td in ctx.tabs
    ]
    r = (
        table(
            ws,
            r + 1,
            [
                "Tab",
                "Files",
                "Rows kept",
                "Mirror rows dropped",
                "Partner rows kept (differ)",
                "Partner rows kept (only on partner)",
            ],
            rows,
            None,
            center_cols=(3, 4, 5, 6),
            freeze=False,
            filt=False,
        )
        + 2
    )
    rec_n, exp_n, miss_tabs = ctx.coverage_summary
    cov_msg = "%d of %d expected firewall tab(s) received reports%s" % (
        rec_n,
        exp_n,
        ("; missing: " + ", ".join(miss_tabs)) if miss_tabs else " (100% coverage)",
    )
    ws.put(r, 1, "Chain of Custody & Governance Evidence", BOLD)
    ws.put(r + 1, 1, "Tool v%s | Config Hash: %s | %s" % (VERSION, ctx.config_hash, cov_msg), NORM)
    cust_rows = [
        [c["role"], c["name"], c["sha256"], c["size_bytes"], c["mtime"]]
        for c in (ctx.input_custody or [])
    ]
    if cust_rows:
        r = (
            table(
                ws,
                r + 2,
                ["Role", "File", "SHA-256", "Size (bytes)", "Modified"],
                cust_rows,
                [14, 46, 66, 14, 20],
                center_cols=(1, 4),
                freeze=False,
                filt=False,
            )
            + 2
        )
    else:
        r += 3
    ws.put(r, 1, "RFC port sheets", BOLD)
    rows = [
        [
            "RFC" + s.number,
            s.filename,
            s.sheet,
            s.date,
            len(s.lines),
            s.change_kind,
            " ".join(s.warnings),
        ]
        for s in sorted(ctx.sheets.values(), key=lambda s: s.number)
    ]
    r = (
        table(
            ws,
            r + 1,
            [
                "RFC",
                "File",
                "Worksheet",
                "Date on sheet",
                "Lines read",
                "Request type",
                "Parse notes",
            ],
            rows,
            None,
            center_cols=(4, 5),
            freeze=False,
            filt=False,
        )
        + 2
    )
    ws.put(r, 1, "Warnings and problems", BOLD)
    msgs = list(ctx.warnings) + [
        ("WARN", "RFC file %s: %s" % p) for p in ctx.sheet_problems
    ]
    for td in ctx.tabs:
        msgs += [("WARN", w) for w in td.warnings]
    for rep in ctx.reports:
        msgs += [
            ("WARN", "%s: %s" % (rep.filename, w)) for w in rep.warnings
        ]
    for i, (sev, m) in enumerate(
        msgs or [("INFO", "No warnings.")], r + 1
    ):
        ws.put(i, 1, sev, status_sty(sev) or CENTER)
        ws.put(i, 2, m)
        ws.merge(i, 2, i, 8)
        ws.heights[i] = 30 if len(m) > 110 else 16
    ws.widths[1] = 46


def _method(ctx, ws):
    title_block(ws, "Audit Methodology & Policy Assumptions")
    p = ctx.cfg["policy"]
    lines = [
        (
            "Inputs",
            (
                "AlgoSec Changes Summary reports and RFC port sheets,"
                " read-only. No network, no AI; same input gives same"
                " output."
            ),
        ),
        (
            "RFC number",
            (
                "9 digits in the rule name (RFC255862839,"
                " RFC_255862839_1, RFC255862839-1 ...). A short suffix"
                " is the rule sequence, not an RFC line number."
            ),
        ),
        (
            "PIR ISSUE = YES",
            (
                "A source IP, destination IP or port of the rule is not"
                " approved by the RFC lines sharing one of its ports."
            ),
        ),
        (
            "PIR ISSUE = NO",
            (
                "Source, destination and ports are all "
                "approved by the RFC port sheet."
            ),
        ),
        (
            "REVIEW",
            (
                "Cannot decide: no RFC sheet, no RFC number, or a"
                " service/address name that has no port or IP. Never"
                " counted as NO."
            ),
        ),
        (
            "Policies",
            "merged_rule=%s, edited_scope=%s, multi_rfc=%s, "
            "multi_rfc_fallback=%s, deny_rules=%s, deny_deviation=%s, "
            "assumed_protocol=%s, combined_row_grouping=%s (see CONFIG)."
            % (p["merged_rule"], p["edited_scope"], p["multi_rfc"],
               p.get("multi_rfc_fallback", "union"), p.get("deny_rules", "check"),
               p.get("deny_deviation", "review"), p.get("assumed_protocol", "review"),
               p.get("combined_row_grouping", "enabled")),
        ),
        (
            "Direction",
            (
                "Blank or Uni-directional: only source to "
                "destination. Bi-directional also approves the reverse."
            ),
        ),
        (
            "Services",
            (
                "AlgoSec gives service names only. Ports are read from"
                " names like TCP_443, 443-tcp, https. Names such as"
                " application-default cannot be resolved and give"
                " REVIEW."
            ),
        ),
        (
            "Asset Owner",
            (
                "Read from the RFC port sheets: Source Owner and Dest."
                " Server Owner of the RFC lines that match the rule's"
                " addresses (all lines of the RFC when none matches)."
                " The same person on both sides is shown once. Blank"
                " when the sheet gives none; SMAX is used only then."
            ),
        ),
        (
            "HA pair",
            (
                "All rows of the primary firewall plus partner rows"
                " that differ (a mirror has same name and identical"
                " content)."
            ),
        ),
        (
            "Not checked",
            (
                "NAT rules and policy-object, topology and risk "
                "entries are not compared with RFC port sheets."
            ),
        ),
        (
            "Traceability",
            (
                "Every row carries its source file and Excel "
                "row; RFC lines are quoted by Sr. No."
            ),
        ),
    ]
    for i, (k, t) in enumerate(lines, 3):
        ws.put(i, 1, k, sty(bold=True))
        ws.put(i, 2, t)
        ws.heights[i] = max(30, 15 * (len(t) // 110 + 1))
    ws.set_widths([24, 120])


def _bar(n, top, width=14):
    return "\u2588" * (int(round(width * n / float(top))) if top else 0)


def _dashboard(ctx, ws):
    status = overall_status(ctx)
    title_block(
        ws,
        "DXC Technology — Firewall Change Audit Executive Dashboard",
        [
            "DXC Technology • Built by Ganesh A | Report date %s | Operator: %s | Run: %s | v%s | %d"
            " AlgoSec file(s), %d RFC sheet(s) | offline"
            % (
                ctx.report_date.strftime("%d-%b-%Y"),
                ctx.operator or "(not set)",
                ctx.run_time,
                VERSION,
                len(ctx.reports),
                len(ctx.sheets),
            )
        ],
    )
    ws.put(4, 1, "Overall audit status", BOLD)
    for c in (2, 3, 4):
        ws.put(4, c, status if c == 2 else None, status_sty(status))
    ws.merge(4, 2, 4, 4)
    st = collections.Counter(
        ctx.verdicts[r.uid].status for r in ctx.rules
    )
    withsheet = sum(
        1 for r in ctx.rules if ctx.verdicts[r.uid].rfc_used
    )
    merged = sum(
        1
        for r in ctx.rules
        if ctx.verdicts[r.uid].merged_note
        and ctx.verdicts[r.uid].status == "NO"
    )
    kp = [
        (
            "Rules audited",
            len(ctx.rules),
            "All rows kept in the consolidated tabs.",
        ),
        (
            "Rules with an RFC port sheet",
            withsheet,
            "These could be compared.",
        ),
        (
            "PIR ISSUE = YES",
            st["YES"],
            "Source, destination or port not approved by the RFC.",
        ),
        ("PIR ISSUE = NO", st["NO"], "Matches the RFC port sheet."),
        (
            "REVIEW",
            st["REVIEW"],
            "Cannot be verified yet (sheet or name missing).",
        ),
        ("N/A", st["N/A"], "Removed rules."),
        (
            " NO with a merged-rule note",
            merged,
            (
                "Counted in NO: the rule merges lines and is broader"
                " than any single line."
            ),
        ),
    ]
    top = 6
    header_row(
        ws,
        top,
        ["Rule results", "Count", "Bar and meaning", "", "", ""],
    )
    ws.merge(top, 3, top, 6)
    big = max(len(ctx.rules), 1)
    for i, (a, b, cmt) in enumerate(kp, top + 1):
        ws.put(i, 1, a)
        ws.put(i, 2, b, CENTER)
        ws.put(i, 3, ("%s %s" % (_bar(b, big), cmt)).strip())
        for cc in (4, 5, 6):
            ws.put(i, cc, None)
        ws.merge(i, 3, i, 6)
    ic = collections.Counter(x.impl for x in ctx.rfc_results)
    pc = collections.Counter(x.pir for x in ctx.rfc_results)
    nosheet = len(_unsheeted(ctx))
    ic["Unable to Verify (no sheet)"] = nosheet
    pc["PIR Evidence Missing"] += nosheet
    impl_list = [
        "Correctly Implemented",
        "Partially Implemented",
        "Incorrectly Implemented",
        "Not Implemented",
        "Unable to Verify",
        "Unable to Verify (no sheet)",
    ]
    pir_list = [
        "PIR Verified",
        "PIR Pending",
        "PIR Deviation Found",
        "PIR Failed",
        "PIR Evidence Missing",
    ]
    r = top + len(kp) + 2
    for title, names, cnt in (
        ("RFC implementation status", impl_list, ic),
        ("PIR status", pir_list, pc),
    ):
        header_row(ws, r, [title, "RFCs", "Bar", "", "", ""])
        ws.merge(r, 3, r, 6)
        tmax = max(max(cnt[a] for a in names), 1)
        for i, a in enumerate(names, r + 1):
            ws.put(i, 1, a)
            ws.put(i, 2, cnt[a], CENTER)
            ws.put(i, 3, _bar(cnt[a], tmax))
            for cc in (4, 5, 6):
                ws.put(i, cc, None)
            ws.merge(i, 3, i, 6)
        r += len(names) + 2
    header_row(
        ws,
        r,
        [
            "By tab",
            "Rules",
            "PIR YES",
            "PIR NO",
            "REVIEW",
            "Risky rules",
        ],
    )
    by = collections.OrderedDict((td.name, []) for td in ctx.tabs)
    for ru in ctx.rules:
        by[ru.tab].append(ru)
    row = r + 1
    for name, rs in by.items():
        if rs:
            s = collections.Counter(
                ctx.verdicts[x.uid].status for x in rs
            )
            for ci, val in enumerate(
                [
                    name,
                    len(rs),
                    s["YES"],
                    s["NO"],
                    s["REVIEW"],
                    sum(
                        1 for x in rs if ctx.verdicts[x.uid].risky_rule
                    ),
                ],
                1,
            ):
                ws.put(row, ci, val, CENTER if ci > 1 else NORM)
            row += 1
    if ctx.job_history:
        row += 1
        ws.put(row, 1, "Recent Job Log (Audit Run History)", BOLD)
        row += 1
        header_row(
            ws,
            row,
            [
                "Run Timestamp",
                "Operator",
                "Report Date",
                "AlgoSec / RFCs",
                "Rules (YES / NO / REV)",
                "Overall Status",
            ],
        )
        row += 1
        for job in ctx.job_history[:10]:
            counts_txt = "%d (%d / %d / %d)" % (
                job.get("rules", 0),
                job.get("pir_yes", 0),
                job.get("pir_no", 0),
                job.get("review", 0),
            )
            files_txt = "%d / %d" % (
                job.get("algosec_files", 0),
                job.get("rfc_sheets", 0),
            )
            vals = [
                job.get("timestamp", ""),
                job.get("operator", ""),
                job.get("report_date", ""),
                files_txt,
                counts_txt,
                job.get("status", ""),
            ]
            for ci, val in enumerate(vals, 1):
                st_cell = (
                    status_sty(val)
                    if ci == 6
                    else (CENTER if ci in (3, 4, 5) else NORM)
                )
                ws.put(row, ci, val, st_cell)
            row += 1
    ws.set_widths([34, 16, 14, 16, 22, 20])


# === run everything ===
def discover_reports(paths, skipped=None):
    out = []
    for p in paths:
        if os.path.isdir(p):
            out += sorted(glob.glob(os.path.join(p, "*.xls*")))
        else:
            out.append(p)
    out = [p for p in out if not os.path.basename(p).startswith("~$")]
    # .xls is accepted: XlsxBook converts AlgoSec's legacy/HTML .xls exports
    ok_ext = (".xlsx", ".xlsm", ".xls")
    if skipped is not None:
        skipped.extend(
            os.path.basename(p)
            for p in out
            if not p.lower().endswith(ok_ext)
        )
    return [p for p in out if p.lower().endswith(ok_ext)]


def _parse_report_date(value, reports):
    if value:
        if isinstance(value, datetime.date):
            return value
        for f in ("%d-%m-%Y", "%d/%m/%Y", "%Y-%m-%d", "%d-%b-%Y"):
            try:
                return datetime.datetime.strptime(value, f).date()
            except ValueError:
                continue
        raise AuditError(
            "Report date %r not understood. Use DD-MM-YYYY." % value
        )
    ends = [r.period[1] for r in reports if r.period]
    return max(ends) if ends else datetime.date.today()


def _free_name(path):
    base, ext = os.path.splitext(path)
    cand, n = path, 2
    while os.path.exists(cand):
        cand = "%s_%d%s" % (base, n, ext)
        n += 1
    return cand


def _check_rfc_dates(ctx):
    limit = ctx.cfg["checks"]["rfc_date_plausibility_days"]
    for s in ctx.sheets.values():
        if s.date is None:
            ctx.warn(
                "RFC%s: no Date found on the port sheet" % s.number,
                "INFO",
            )
            continue
        delta = (ctx.report_date - s.date).days
        if delta < 0:
            ctx.warn(
                "RFC%s: sheet date %s is after the report date;"
                " probably a typo" % (s.number, s.date),
                "WARN",
            )
        elif delta > limit:
            ctx.warn(
                "RFC%s: sheet date %s is %d days before the report"
                " date; probably a typo in the year"
                % (s.number, s.date, delta),
                "WARN",
            )



def build_smax_browser_script(rfc_numbers, base_url=None, tenant_id=None):
    base = (base_url or CONFIG["smax"]["base_url"] or "").rstrip("/")
    tid = str(tenant_id or CONFIG["smax"]["tenant_id"] or "").strip()
    if not base or not tid:
        raise AuditError(
            "SMAX base_url and tenant_id must be set in the config"
            " (smax.base_url / smax.tenant_id)."
        )
    rfcs_json = json.dumps([str(x).strip() for x in rfc_numbers if str(x).strip()])
    return (
        "(async () => {\n"
        "  const base = %s;\n"
        "  const tid = %s;\n"
        "  const rfcs = %s;\n"
        "  let ok = 0, miss = 0;\n"
        "  for (let i = 0; i < rfcs.length; i++) {\n"
        "    const id = rfcs[i];\n"
        "    try {\n"
        "      const res = await fetch(`${base}/rest/${tid}/ems/Change/${id}?layout=ChangeAttachments`, {credentials: 'include'});\n"
        "      const data = await res.json();\n"
        "      const ent = (data.entities || [])[0];\n"
        "      let raw = ent && ent.properties && ent.properties.ChangeAttachments;\n"
        "      if (typeof raw === 'string') { try { raw = JSON.parse(raw); } catch(e) { raw = null; } }\n"
        "      const items = (raw && (raw.complexTypeProperties || raw.attachments || raw)) || [];\n"
        "      const xls = (Array.isArray(items) ? items : []).filter(a => {\n"
        "        const p = (a && a.properties) || a || {};\n"
        "        const fn = String(p.file_name || '').toLowerCase();\n"
        "        const ext = String(p.file_extension || '').toLowerCase();\n"
        "        return ext === 'xlsx' || ext === 'xlsm' || fn.endsWith('.xlsx') || fn.endsWith('.xlsm');\n"
        "      });\n"
        "      if (!xls.length) { console.warn(`[${i+1}/${rfcs.length}] RFC${id}: no .xlsx attachment`); miss++; continue; }\n"
        "      for (let k = 0; k < xls.length; k++) {\n"
        "        const p = xls[k].properties || xls[k];\n"
        "        const aid = p.id;\n"
        "        const ext = (p.file_extension || 'xlsx').replace(/^\\./, '');\n"
        "        const outName = xls.length === 1 ? `RFC${id}.${ext}` : `RFC${id}_${k+1}.${ext}`;\n"
        "        const fRes = await fetch(`${base}/rest/${tid}/frs/file-list/${aid}`, {credentials: 'include'});\n"
        "        const blob = await fRes.blob();\n"
        "        const a = document.createElement('a');\n"
        "        a.href = URL.createObjectURL(blob);\n"
        "        a.download = outName;\n"
        "        document.body.appendChild(a);\n"
        "        a.click();\n"
        "        a.remove();\n"
        "        console.log(`[${i+1}/${rfcs.length}] Downloaded ${outName}`);\n"
        "        ok++;\n"
        "        await new Promise(r => setTimeout(r, 400));\n"
        "      }\n"
        "    } catch (err) { console.error(`RFC${id} failed:`, err); miss++; }\n"
        "  }\n"
        "  console.log(`Done: ${ok} file(s) downloaded, ${miss} RFC(s) skipped/failed.`);\n"
        "})();"
    ) % (json.dumps(base), json.dumps(tid), rfcs_json)


def smax_fetch_command(rfc_numbers, out_dir, cfg, user, script_path=None):
    sp = script_path or os.path.join(tool_dir(), "smax_fetch.py")
    s_cfg = (cfg or {}).get("smax", {})
    base = s_cfg.get("base_url") or CONFIG["smax"]["base_url"]
    tid = str(s_cfg.get("tenant_id") or CONFIG["smax"]["tenant_id"])
    rfcs = [str(x).strip() for x in rfc_numbers if str(x).strip()]
    return [
        sys.executable, sp,
        "--base-url", base,
        "--tenant", tid,
        "--user", user,
        "--out", out_dir,
        "--stdin-pw",
        "--rfc",
    ] + rfcs


def csv_safe(v):
    if isinstance(v, (datetime.date, datetime.datetime)):
        return v.strftime("%Y-%m-%d")
    s = "" if v is None else str(v)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def reexport_with_overrides(ctx, out_dir, overrides_path=None):
    """Re-apply reviewer overrides to an existing AuditContext and write
    fresh Daily_Consolidated and RFC_Audit_Report workbooks without
    re-reading AlgoSec/RFC/SMAX inputs."""
    cfg = ctx.cfg
    ctx.verdicts = dict(
        (r.uid, evaluate_rule(r, ctx.sheets, cfg)) for r in ctx.rules
    )
    ov_path = _resolve_overrides(cfg, overrides_path)
    finalize_review(
        ctx, ov_path, (cfg.get("review") or {}).get("require_approval", True)
    )
    ctx.rfc_quality = check_rfc_quality(ctx.sheets, cfg)
    rqc = ctx.rfc_quality["counts"]
    if rqc.get("HIGH") or rqc.get("MEDIUM"):
        ctx.warn("RFC Quality Pre-Check: %d HIGH, %d MEDIUM, %d LOW issue(s) across %d RFC line(s)." % (rqc.get("HIGH", 0), rqc.get("MEDIUM", 0), rqc.get("LOW", 0), ctx.rfc_quality["total_lines"]), "WARN")
    ctx.rfc_results = evaluate_rfcs(ctx.sheets, ctx.rules, ctx.verdicts)
    ctx.unexpected = find_unexpected(ctx.rules, ctx.verdicts)
    ctx.status = overall_status(ctx)
    os.makedirs(out_dir, exist_ok=True)
    stamp = ctx.report_date.strftime("%d-%m-%Y")
    daily_path = _free_name(
        os.path.join(out_dir, "Daily_Consolidated_%s.xlsx" % stamp)
    )
    audit_path = _free_name(
        os.path.join(out_dir, "RFC_Audit_Report_%s.xlsx" % stamp)
    )
    outs = [write_daily(ctx, daily_path), write_audit(ctx, audit_path)]
    ctx.output_custody = [_file_custody(p, "Output") for p in outs]
    return outs


# === IP decommission / rulebase scanner ===
def parse_decom_ip_input(text_or_path):
    """Parse pasted IPs/CIDRs/ranges or a .txt/.csv/.xlsx file into (targets, combined_ipset).
    targets is a list of (label, IPSet)."""
    raw_lines = []
    tp = (text_or_path or "").strip()
    if tp and os.path.isfile(tp):
        low = tp.lower()
        if low.endswith((".xlsx", ".xlsm")):
            bk = XlsxBook(tp)
            try:
                for sn in bk.visible_names():
                    for r in bk.rows(sn):
                        for c in r:
                            s = clean(c).strip()
                            if s:
                                raw_lines.append(s)
            finally:
                bk.close()
        else:
            for enc in ("utf-8-sig", "cp1252"):
                try:
                    with open(tp, "r", encoding=enc, errors="strict") as f:
                        raw_lines = f.read().splitlines()
                    break
                except UnicodeDecodeError:
                    continue
    else:
        raw_lines = tp.splitlines()

    targets = []
    seen_labels = set()
    combined = IPSet()
    for line in raw_lines:
        for tok in re.split(r"[,;\s]+", clean(line).strip()):
            t = tok.strip()
            if not t:
                continue
            ips = parse_ip_text(t)
            if not ips:
                continue
            if t not in seen_labels:
                seen_labels.add(t)
                targets.append((t, ips))
            combined = combined | ips
    return targets, combined


def _rulebase_rows(path):
    low = path.lower()
    if low.endswith(".csv"):
        for enc in ("utf-8-sig", "cp1252"):
            try:
                with open(path, "r", encoding=enc, newline="") as f:
                    sample = f.read(4096)
                    f.seek(0)
                    try:
                        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
                    except csv.Error:
                        dialect = csv.excel
                    return [("CSV", [list(r) for r in csv.reader(f, dialect)])]
            except UnicodeDecodeError:
                continue
        raise AuditError("%s: cannot decode CSV file" % os.path.basename(path))
    bk = XlsxBook(path)
    try:
        out = []
        vnames = bk.visible_names()
        ordered = sorted(
            vnames,
            key=lambda s: (
                0 if s.strip().upper() in ("RULES", "POLICY", "RULEBASE", "SECURITY RULES") else 1
            ),
        )
        for sn in ordered:
            rows = bk.rows(sn)
            if rows:
                out.append((sn, rows))
        return out
    finally:
        bk.close()


def _find_rulebase_header(rows):
    for i, r in enumerate(rows[:30]):
        cl = [clean(c).strip().lower() for c in r]
        has_src = any(x in ("source", "src", "source address", "source ip") for x in cl)
        has_dst = any(x in ("destination", "dest", "dst", "destination address", "destination ip") for x in cl)
        if has_src and has_dst:
            return i, [clean(c).strip() for c in r]
    return None, None


def _tab_for_device(device, cfg):
    for t in (cfg or CONFIG)["tabs"]:
        for pat in t["patterns"]:
            if pattern_matches(pat, device):
                return t["name"]
    return device or "Unmapped"


def read_rulebase_file(path, cfg=None):
    cfg = cfg or CONFIG
    bname = os.path.basename(path)
    dev = device_from_filename(bname)
    tab = _tab_for_device(dev, cfg)
    sheets = _rulebase_rows(path)
    rules_out = []
    for sname, rows in sheets:
        hi, headers = _find_rulebase_header(rows)
        if hi is None:
            continue
        while headers and not headers[-1]:
            headers.pop()
        hl = [h.lower() for h in headers]

        def col_idx(names):
            for n in names:
                if n in hl:
                    return hl.index(n)
            return None

        c_name = col_idx(("name", "rule name", "rule_name"))
        c_no = col_idx(("no.", "rule no.", "rule no", "#", "number", "rule #"))
        c_src = col_idx(("source", "src", "source address", "source ip"))
        c_dst = col_idx(("destination", "dest", "dst", "destination address", "destination ip"))
        c_svc = col_idx(("service", "services & applications", "services", "port", "ports"))
        c_act = col_idx(("action",))
        c_en = col_idx(("enable", "status", "enabled", "state"))
        c_desc = col_idx(("description", "comments", "comment", "justification"))
        c_ct = col_idx(("change type",))
        c_hits = col_idx(("hits", "hit count", "hits count", "usage", "matched count"))
        c_fz = col_idx(("from zone", "source zone"))
        c_tz = col_idx(("to zone", "destination zone"))

        for ri in range(hi + 1, len(rows)):
            r = rows[ri]
            if not any(clean(x).strip() for x in r):
                continue
            first_l = clean(r[0] if r else "").strip().lower()
            if first_l.startswith("nat rules") or first_l == "change type":
                continue

            def val(ci):
                return r[ci] if ci is not None and ci < len(r) else None

            ct_val = clean(val(c_ct)).strip()
            if ct_val.lower() in ("removed", "deleted"):
                continue
            src_cell = val(c_src)
            dst_cell = val(c_dst)
            s_res = parse_addr_cell(src_cell)
            d_res = parse_addr_cell(dst_cell)
            if not (s_res.ips or d_res.ips):
                continue
            rules_out.append({
                "tab": tab,
                "device": dev,
                "file": bname,
                "sheet": sname,
                "row": ri + 1,
                "rule_no": _first_line(val(c_no)) or "",
                "rule_name": " ".join(after_state(val(c_name))) or ("Row %d" % (ri + 1)),
                "src": s_res.ips,
                "dst": d_res.ips,
                "src_raw": " ".join(after_state(src_cell)),
                "dst_raw": " ".join(after_state(dst_cell)),
                "service": ", ".join(after_state(val(c_svc))),
                "ports": parse_services([("tcp/" + t if t.isdigit() else t) for t in after_state(val(c_svc))], cfg.get("named_services")).ports,
                "action": _first_line(val(c_act)),
                "status": _first_line(val(c_en)) or "Enabled",
                "hits": clean(val(c_hits)).strip(),
                "zones": (_first_line(val(c_fz)).lower(), _first_line(val(c_tz)).lower()),
                "description": " ".join(after_state(val(c_desc))),
            })
        if rules_out:
            break
    return rules_out


def scan_decommission_ips(rule_paths, ip_input, cfg=None):
    cfg = cfg or load_config()
    targets, combined = parse_decom_ip_input(ip_input)
    if not targets:
        raise AuditError("No valid IPv4 addresses, CIDRs, or ranges found in the Decommission IP input.")
    files = []
    for p in rule_paths:
        if os.path.isdir(p):
            for fn in sorted(os.listdir(p)):
                if fn.startswith("~$"):
                    continue
                if fn.lower().endswith((".xlsx", ".xlsm", ".csv")):
                    files.append(os.path.join(p, fn))
        elif os.path.isfile(p):
            files.append(p)
    if not files:
        raise AuditError("No .xlsx, .xlsm, or .csv rulebase files found.")

    matches = []
    warnings = []
    total_rules = 0
    files_scanned = 0
    ip_hits = dict((lbl, {"count": 0, "tabs": set(), "delete": 0, "edit": 0}) for lbl, _ in targets)
    tab_stats = collections.OrderedDict()

    def _read_one_rb(fp):
        return fp, read_rulebase_file(fp, cfg)

    parsed_files = []
    if len(files) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(files))) as _ex:
            futs = [_ex.submit(_read_one_rb, fp) for fp in files]
            for fut, fp in zip(futs, files):
                try:
                    parsed_files.append(fut.result())
                except Exception:
                    parsed_files.append((fp, []))
    else:
        for fp in files:
            try:
                parsed_files.append(_read_one_rb(fp))
            except Exception:
                parsed_files.append((fp, []))

    for fp, rlist in parsed_files:
        if not rlist:
            continue
        files_scanned += 1
        total_rules += len(rlist)
        for r in rlist:
            src_hit = r["src"] & combined
            dst_hit = r["dst"] & combined
            if not (src_hit or dst_hit):
                continue
            if src_hit and dst_hit:
                side = "Both"
            elif src_hit:
                side = "Source"
            else:
                side = "Destination"

            src_rem = r["src"] - combined
            dst_rem = r["dst"] - combined
            if (src_hit and not src_rem) or (dst_hit and not dst_rem):
                rec_action = "DELETE ENTIRE RULE"
            else:
                rec_action = "EDIT RULE (Remove IP)"

            matched_lbls = []
            both_hit = src_hit | dst_hit
            for lbl, tip in targets:
                if tip.overlaps(both_hit):
                    matched_lbls.append(lbl)
                    ip_hits[lbl]["count"] += 1
                    ip_hits[lbl]["tabs"].add(r["tab"])
                    if rec_action.startswith("DELETE"):
                        ip_hits[lbl]["delete"] += 1
                    else:
                        ip_hits[lbl]["edit"] += 1

            ts = tab_stats.setdefault(r["tab"], {"matched": 0, "delete": 0, "edit": 0, "src": 0, "dst": 0, "both": 0})
            ts["matched"] += 1
            if rec_action.startswith("DELETE"):
                ts["delete"] += 1
            else:
                ts["edit"] += 1
            if side == "Both":
                ts["both"] += 1
            elif side == "Source":
                ts["src"] += 1
            else:
                ts["dst"] += 1

            matches.append({
                "tab": r["tab"],
                "device": r["device"],
                "file": r["file"],
                "row": r["row"],
                "rule_no": r["rule_no"],
                "rule_name": r["rule_name"],
                "matched_ips": ", ".join(matched_lbls),
                "match_side": side,
                "rfc_action": rec_action,
                "orig_src": r["src"].summary(5),
                "rem_src": src_rem.summary(5) if src_rem else "(NONE - EMPTY)",
                "orig_dst": r["dst"].summary(5),
                "rem_dst": dst_rem.summary(5) if dst_rem else "(NONE - EMPTY)",
                "service": r["service"],
                "action": r["action"],
                "status": r["status"],
                "description": r["description"],
            })

    ip_summary = []
    for lbl, _ in targets:
        st = ip_hits[lbl]
        ip_summary.append({
            "ip": lbl,
            "status": "FOUND" if st["count"] else "NOT FOUND",
            "hits": st["count"],
            "delete": st["delete"],
            "edit": st["edit"],
            "tabs": ", ".join(sorted(st["tabs"])),
        })

    return {
        "targets": [lbl for lbl, _ in targets],
        "files_scanned": files_scanned,
        "total_rules": total_rules,
        "matches": matches,
        "ip_summary": ip_summary,
        "tab_summary": tab_stats,
        "warnings": warnings,
    }


def export_decom_xlsx(res, out_path):
    bk = Book()
    ws_sum = bk.sheet("Decommission Summary")
    matches = res["matches"]
    del_n = sum(1 for m in matches if m["rfc_action"].startswith("DELETE"))
    edit_n = len(matches) - del_n
    found_ips = sum(1 for x in res["ip_summary"] if x["status"] == "FOUND")
    miss_ips = len(res["ip_summary"]) - found_ips

    title_block(
        ws_sum,
        "DXC Technology — Server IP Decommission & RFC Impact Summary",
        [
            "DXC Technology • Built by Ganesh A | Tool v%s | Generated: %s"
            % (VERSION, datetime.datetime.now().strftime("%Y-%m-%d %H:%M")),
            "Files Scanned: %d | Total Rules Checked: %d | Matched Rules: %d (Delete: %d | Edit: %d)"
            % (res["files_scanned"], res["total_rules"], len(matches), del_n, edit_n),
        ],
    )
    kpi_hdr = ["Target IPs", "IPs Found", "IPs Not Found", "Rules Scanned", "Matched Rules", "Delete Rule", "Edit Rule"]
    kpi_vals = [len(res["ip_summary"]), found_ips, miss_ips, res["total_rules"], len(matches), del_n, edit_n]
    for ci, (kh, kv) in enumerate(zip(kpi_hdr, kpi_vals), 1):
        ws_sum.put(5, ci, kh, sty(bold=True, fill="1F3864", color="FFFFFF", h="center"))
        ksty = status_sty("YES") if (kh == "Delete Rule" and kv) else (YELLOW if (kh == "Edit Rule" and kv) else sty(bold=True, fill="EDF3FC", h="center"))
        ws_sum.put(6, ci, kv, ksty)

    t_rows = [
        [tab, s["matched"], s["delete"], s["edit"], s["src"], s["dst"], s["both"]]
        for tab, s in res["tab_summary"].items()
    ]
    if not t_rows:
        t_rows = [["(No rules matched any target decommission IP)", 0, 0, 0, 0, 0, 0]]
    table(
        ws_sum, 8,
        ["Firewall Tab", "Matched Rules", "Delete Rule", "Edit Rule", "Source Only", "Dest Only", "Both Sides"],
        t_rows, [24, 14, 14, 14, 14, 14, 14],
        center_cols=range(2, 8), freeze=False, filt=False,
    )
    ws_sum.fit = True

    ws_det = bk.sheet("RFC Decommission Detail")
    title_block(
        ws_det,
        "RFC-Ready Firewall Decommission Action Sheet",
        ["Attach this sheet to your Decommission RFC. DELETE ENTIRE RULE = removing the IP leaves Source or Destination empty."],
    )
    det_hdr = [
        "Firewall Tab", "Device", "Row", "Rule No.", "Rule Name",
        "Matched Decom IP(s)", "Match Side", "Recommended RFC Action",
        "Original Source", "Remaining Active Source",
        "Original Destination", "Remaining Active Destination",
        "Service", "Action", "Status", "Description", "Source File",
    ]
    det_rows = [
        [
            m["tab"], m["device"], m["row"], m["rule_no"], m["rule_name"],
            m["matched_ips"], m["match_side"], m["rfc_action"],
            m["orig_src"], m["rem_src"], m["orig_dst"], m["rem_dst"],
            m["service"], m["action"], m["status"], m["description"], m["file"],
        ]
        for m in matches
    ]
    table(
        ws_det, 4, det_hdr,
        det_rows or [["(No matching rules found)", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", ""]],
        [14, 20, 7, 10, 26, 24, 12, 24, 30, 30, 30, 30, 20, 10, 10, 32, 38],
        center_cols=(3, 4, 7, 14, 15),
    )
    for ri, m in enumerate(matches, 5):
        ws_det.restyle(ri, 8, status_sty("YES") if m["rfc_action"].startswith("DELETE") else YELLOW)
    ws_det.fit = True

    ws_ip = bk.sheet("IP Hit Matrix")
    title_block(ws_ip, "Server IP Decommission Coverage Matrix", ["Shows every requested server IP and whether any firewall rule references it."])
    ip_rows = [
        [x["ip"], x["status"], x["hits"], x["delete"], x["edit"], x["tabs"]]
        for x in res["ip_summary"]
    ]
    table(
        ws_ip, 4,
        ["Server IP / CIDR", "Status", "Total Rule Hits", "Delete Rule", "Edit Rule", "Firewalls"],
        ip_rows, [24, 14, 14, 14, 14, 48],
        center_cols=(2, 3, 4, 5),
    )
    for ri, x in enumerate(res["ip_summary"], 5):
        ws_ip.restyle(ri, 2, status_sty("YES" if x["status"] == "FOUND" else "NO"))
    ws_ip.fit = True

    bk.save(out_path)
    return out_path


def _is_rule_disabled(status_txt):
    s = (status_txt or "").strip().lower()
    return s.startswith(("disable", "no", "false", "off", "inactive"))


def scan_rule_optimization(rule_paths, cfg=None):
    cfg = cfg or load_config()
    files = []
    for p in rule_paths:
        if os.path.isdir(p):
            for fn in sorted(os.listdir(p)):
                if not fn.startswith("~$") and fn.lower().endswith((".xlsx", ".xlsm", ".csv")):
                    files.append(os.path.join(p, fn))
        elif os.path.isfile(p):
            files.append(p)
    if not files:
        raise AuditError("No .xlsx, .xlsm, or .csv rulebase files found.")

    by_file = collections.OrderedDict()
    warnings = []
    total_rules = 0
    files_scanned = 0
    def _read_one_rb(fp):
        return fp, read_rulebase_file(fp, cfg)

    parsed_files = []
    if len(files) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(files))) as _ex:
            futs = [_ex.submit(_read_one_rb, fp) for fp in files]
            for fut, fp in zip(futs, files):
                try:
                    parsed_files.append(fut.result())
                except Exception:
                    parsed_files.append((fp, []))
    else:
        for fp in files:
            try:
                parsed_files.append(_read_one_rb(fp))
            except Exception:
                parsed_files.append((fp, []))

    for fp, rlist in parsed_files:
        if not rlist:
            continue
        files_scanned += 1
        total_rules += len(rlist)
        by_file[fp] = rlist

    shadowed = []
    mergeable = []
    cleanup = []

    for fp, rlist in by_file.items():
        # Disabled & Zero-Hit rules
        for r in rlist:
            dis = _is_rule_disabled(r["status"])
            h_txt = (r.get("hits") or "").strip()
            zero_hit = h_txt.isdigit() and int(h_txt) == 0
            if dis or zero_hit:
                reasons = []
                if dis:
                    reasons.append("Disabled rule")
                if zero_hit:
                    reasons.append("0 hits (unused)")
                cleanup.append({
                    "tab": r["tab"], "file": r["file"], "row": r["row"],
                    "rule_no": r["rule_no"], "rule_name": r["rule_name"],
                    "issue": " / ".join(reasons),
                    "src": r["src"].summary(4), "dst": r["dst"].summary(4),
                    "service": r["service"], "action": r["action"],
                    "status": r["status"], "hits": h_txt,
                    "recommendation": "Review & remove if no longer required",
                })

        # Enabled rules for O(N) Hash-Indexed Shadow/Duplicate/Merge analysis (scales to 70,000+ rules)
        en_rules = [r for r in rlist if not _is_rule_disabled(r["status"]) and r["src"] and r["dst"] and r["ports"]]
        exact_seen = {}
        broad_by_zone = {}
        by_sd, by_sp, by_dp = {}, {}, {}

        for idx_r, b in enumerate(en_rules):
            s_iv = tuple(b["src"].iv)
            d_iv = tuple(b["dst"].iv)
            p_iv = tuple(b["ports"].items())
            act_l = b["action"].lower()
            zn = b["zones"]

            ex_k = (zn, s_iv, d_iv, p_iv)
            first_ex = exact_seen.get(ex_k)
            is_shadowed = False
            if first_ex is not None:
                kind = "Duplicate Rule" if first_ex["action"].lower() == act_l else "Shadowed (Blocked/Conflicting Action)"
                shadowed.append({
                    "tab": b["tab"], "file": b["file"], "kind": kind,
                    "shadowed_no": b["rule_no"], "shadowed_name": b["rule_name"], "shadowed_row": b["row"],
                    "by_no": first_ex["rule_no"], "by_name": first_ex["rule_name"], "by_row": first_ex["row"],
                    "src": b["src"].summary(4), "dst": b["dst"].summary(4),
                    "service": b["ports"].fmt() or b["service"], "action": b["action"],
                    "recommendation": "Remove duplicate/shadowed rule (already covered by %s)" % first_ex["rule_name"],
                })
                is_shadowed = True
            else:
                exact_seen[ex_k] = b

            b_s0, b_s1 = s_iv[0][0], s_iv[-1][1]
            b_d0, b_d1 = d_iv[0][0], d_iv[-1][1]
            if not is_shadowed:
                for a, a_s0, a_s1, a_d0, a_d1 in broad_by_zone.get(zn, ()):
                    if a_s0 <= b_s0 and a_s1 >= b_s1 and a_d0 <= b_d0 and a_d1 >= b_d1:
                        if not (b["src"] - a["src"]) and not (b["dst"] - a["dst"]) and not (b["ports"] - a["ports"]):
                            kind = "Shadowed (Same Action)" if a["action"].lower() == act_l else "Shadowed (Blocked/Conflicting Action)"
                            shadowed.append({
                                "tab": b["tab"], "file": b["file"], "kind": kind,
                                "shadowed_no": b["rule_no"], "shadowed_name": b["rule_name"], "shadowed_row": b["row"],
                                "by_no": a["rule_no"], "by_name": a["rule_name"], "by_row": a["row"],
                                "src": b["src"].summary(4), "dst": b["dst"].summary(4),
                                "service": b["ports"].fmt() or b["service"], "action": b["action"],
                                "recommendation": "Remove duplicate/shadowed rule (already covered by %s)" % a["rule_name"],
                            })
                            is_shadowed = True
                            break

            is_broad = (b_s1 > b_s0) or (b_d1 > b_d0) or len(s_iv) > 1 or len(d_iv) > 1 or any(hi > lo for _, lo, hi in p_iv)
            if is_broad:
                broad_by_zone.setdefault(zn, []).append((b, b_s0, b_s1, b_d0, b_d1))

            by_sd.setdefault((zn, act_l, s_iv, d_iv), []).append((idx_r, b, p_iv))
            by_sp.setdefault((zn, act_l, s_iv, p_iv), []).append((idx_r, b, d_iv))
            by_dp.setdefault((zn, act_l, d_iv, p_iv), []).append((idx_r, b, s_iv))

        seen_pairs = set()
        for grp_map, m_type in (
            (by_sd, "Merge Services (Same Src & Dst)"),
            (by_sp, "Merge Destinations (Same Src & Service)"),
            (by_dp, "Merge Sources (Same Dst & Service)"),
        ):
            for grp in grp_map.values():
                if len(grp) < 2:
                    continue
                ia, a, ka = grp[0]
                for ib, b, kb in grp[1:]:
                    if ka == kb:
                        continue
                    pk = (min(ia, ib), max(ia, ib))
                    if pk in seen_pairs:
                        continue
                    seen_pairs.add(pk)
                    mergeable.append({
                        "tab": a["tab"], "file": a["file"], "merge_type": m_type,
                        "rule_a": "%s (Row %d)" % (a["rule_name"], a["row"]),
                        "rule_b": "%s (Row %d)" % (b["rule_name"], b["row"]),
                        "combined_src": (a["src"] | b["src"]).summary(4),
                        "combined_dst": (a["dst"] | b["dst"]).summary(4),
                        "combined_svc": (a["ports"] | b["ports"]).fmt(),
                        "action": a["action"],
                        "recommendation": "Consolidate into 1 rule",
                    })

    return {
        "files_scanned": files_scanned,
        "total_rules": total_rules,
        "shadowed": shadowed,
        "mergeable": mergeable,
        "cleanup": cleanup,
        "warnings": warnings,
    }


def export_optimization_xlsx(res, out_path):
    bk = Book()
    ws0 = bk.sheet("Optimization Summary")
    title_block(
        ws0,
        "DXC Technology — Firewall Rule Optimization & Cleanup Report",
        [
            "DXC Technology • Built by Ganesh A | Tool v%s | Generated: %s"
            % (VERSION, datetime.datetime.now().strftime("%Y-%m-%d %H:%M")),
            "Files Scanned: %d | Total Rules: %d | Candidates Found: %d"
            % (res["files_scanned"], res["total_rules"], len(res["shadowed"]) + len(res["mergeable"]) + len(res["cleanup"])),
        ],
    )
    kpi_hdr = ["Files Scanned", "Total Rules", "Shadowed / Duplicate", "Mergeable Pairs", "Disabled / Unused"]
    kpi_vals = [res["files_scanned"], res["total_rules"], len(res["shadowed"]), len(res["mergeable"]), len(res["cleanup"])]
    for ci, (kh, kv) in enumerate(zip(kpi_hdr, kpi_vals), 1):
        ws0.put(5, ci, kh, sty(bold=True, fill="1F3864", color="FFFFFF", h="center"))
        ksty = status_sty("YES") if (kh == "Shadowed / Duplicate" and kv) else (YELLOW if kv and ci > 2 else sty(bold=True, fill="EDF3FC", h="center"))
        ws0.put(6, ci, kv, ksty)
    ws0.fit = True

    ws1 = bk.sheet("Shadowed & Duplicate")
    title_block(ws1, "Shadowed & Duplicate Rules (Safe Removal Candidates)", ["Rules completely covered by an earlier enabled rule on the same firewall."])
    s_rows = [
        [x["tab"], x["kind"], x["shadowed_no"], x["shadowed_name"], x["shadowed_row"], x["by_no"], x["by_name"], x["by_row"], x["src"], x["dst"], x["service"], x["action"], x["recommendation"]]
        for x in res["shadowed"]
    ]
    table(ws1, 4, ["Tab", "Finding", "Rule No.", "Shadowed Rule", "Row", "Covered By No.", "Covered By Rule", "By Row", "Source", "Destination", "Service", "Action", "Recommendation"],
          s_rows or [["(None found)", "", "", "", "", "", "", "", "", "", "", "", ""]],
          [14, 24, 10, 24, 7, 12, 24, 7, 26, 26, 20, 10, 38], center_cols=(3, 5, 6, 8, 12))
    ws1.fit = True

    ws2 = bk.sheet("Mergeable Rules")
    title_block(ws2, "Rule Consolidation Candidates (Mergeable Pairs)", ["Pairs of rules with 2 identical dimensions that can be combined into 1 rule."])
    m_rows = [
        [x["tab"], x["merge_type"], x["rule_a"], x["rule_b"], x["combined_src"], x["combined_dst"], x["combined_svc"], x["action"], x["recommendation"]]
        for x in res["mergeable"]
    ]
    table(ws2, 4, ["Tab", "Merge Type", "Rule A", "Rule B", "Combined Source", "Combined Destination", "Combined Service", "Action", "Recommendation"],
          m_rows or [["(None found)", "", "", "", "", "", "", "", ""]],
          [14, 30, 26, 26, 28, 28, 22, 10, 26], center_cols=(8,))
    ws2.fit = True

    ws3 = bk.sheet("Disabled & Unused")
    title_block(ws3, "Disabled & Zero-Hit Cleanup Candidates", ["Disabled rules or rules with 0 hits in the AlgoSec export."])
    c_rows = [
        [x["tab"], x["rule_no"], x["rule_name"], x["row"], x["issue"], x["src"], x["dst"], x["service"], x["action"], x["status"], x["hits"], x["recommendation"]]
        for x in res["cleanup"]
    ]
    table(ws3, 4, ["Tab", "Rule No.", "Rule Name", "Row", "Issue", "Source", "Destination", "Service", "Action", "Status", "Hits", "Recommendation"],
          c_rows or [["(None found)", "", "", "", "", "", "", "", "", "", "", ""]],
          [14, 10, 24, 7, 22, 26, 26, 20, 10, 12, 10, 32], center_cols=(2, 4, 9, 10, 11))
    ws3.fit = True

    bk.save(out_path)
    return out_path


def backup_audit_run(ctx, outs, out_dir):
    """Create a compressed timestamped backup ZIP of audit outputs, JSON snapshot, and config."""
    bdir = os.path.join(out_dir, "audit_backups")
    os.makedirs(bdir, exist_ok=True)
    stamp = ctx.report_date.strftime("%d-%m-%Y")
    ts = datetime.datetime.now().strftime("%H%M%S")
    zpath = _free_name(os.path.join(bdir, "Audit_Backup_%s_%s.zip" % (stamp, ts)))
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for p in outs or []:
            if p and os.path.isfile(p):
                z.write(p, os.path.basename(p))
        snap = json.dumps(results_to_dict(ctx), indent=1, default=str)
        z.writestr("audit_snapshot.json", snap)
        for cfg_name in (CONFIG_FILE, OVERRIDES_FILE):
            cp = os.path.join(tool_dir(), cfg_name)
            if os.path.isfile(cp):
                z.write(cp, cfg_name)
    return zpath


def compare_with_previous_run(ctx, out_dir):
    """Compare current AuditContext against the most recent backup ZIP's audit_snapshot.json."""
    bdir = os.path.join(out_dir, "audit_backups")
    res = {
        "prev_date": "",
        "prev_file": "",
        "new_rules": 0,
        "resolved": 0,
        "regressed": 0,
        "still_yes": 0,
        "changed": [],
    }
    if not os.path.isdir(bdir):
        return res
    cur_zp = os.path.abspath(getattr(ctx, "backup_path", "") or "")
    zips = [
        os.path.join(bdir, f)
        for f in sorted(os.listdir(bdir), reverse=True)
        if f.startswith("Audit_Backup_") and f.lower().endswith(".zip")
        and os.path.abspath(os.path.join(bdir, f)) != cur_zp
    ]
    zips.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    prev_snap = None
    prev_name = ""
    for zp in zips:
        try:
            with zipfile.ZipFile(zp, "r") as z:
                if "audit_snapshot.json" in z.namelist():
                    prev_snap = json.loads(z.read("audit_snapshot.json").decode("utf-8", errors="replace"))
                    prev_name = os.path.basename(zp)
                    break
        except (OSError, ValueError, zipfile.BadZipFile):
            continue
    if not prev_snap:
        return res
    res["prev_date"] = prev_snap.get("report_date", "")
    res["prev_file"] = prev_name
    prev_map = {}
    for pr in prev_snap.get("rules", []):
        key = (pr.get("tab", ""), (pr.get("name", "") or "").strip().lower())
        prev_map[key] = pr
    for r in ctx.rules:
        v = ctx.verdicts[r.uid]
        key = (r.tab, r.name.strip().lower())
        pr = prev_map.get(key)
        if pr is None:
            res["new_rules"] += 1
            res["changed"].append((r.tab, r.name, "(New)", v.status))
        else:
            was = pr.get("status", "")
            now = v.status
            if was != now:
                res["changed"].append((r.tab, r.name, was, now))
                if was in ("YES", "REVIEW") and now == "NO":
                    res["resolved"] += 1
                elif was == "NO" and now == "YES":
                    res["regressed"] += 1
            if now == "YES":
                res["still_yes"] += 1
    return res


# === multi-day master consolidator (e.g. 90 days) ===
def merge_consolidated_folder(in_dir, out_dir, fmt="both", progress=None):
    if not os.path.isdir(in_dir):
        raise AuditError("Consolidated sheets folder not found: %s" % in_dir)
    files = [
        os.path.join(in_dir, f)
        for f in sorted(os.listdir(in_dir))
        if f.lower().startswith("daily_consolidated_")
        and f.lower().endswith((".xlsx", ".xlsm"))
        and not f.startswith("~$")
    ]
    if not files:
        raise AuditError("No Daily_Consolidated_*.xlsx files found in: %s" % in_dir)

    tab_headers = collections.OrderedDict()
    tab_rows = collections.OrderedDict()
    seen_keys = collections.defaultdict(set)
    dups_skipped = 0
    flat_headers = ["Firewall Tab"]
    flat_h_low = {"firewall tab"}
    flat_records = []
    files_read = 0

    for fp in files:
        bname = os.path.basename(fp)
        if progress:
            progress("Reading %s" % bname)
        bk = XlsxBook(fp)
        try:
            for sname in bk.visible_names():
                if sname.strip().lower() == "summary":
                    continue
                rows = bk.rows(sname)
                if not rows or len(rows) < 2:
                    continue
                raw_hdr = [clean(h).strip() for h in rows[0]]
                while raw_hdr and not raw_hdr[-1]:
                    raw_hdr.pop()
                if not raw_hdr:
                    continue
                hdr = []
                app_seen = 0
                for h in raw_hdr:
                    if h.lower() == "application":
                        app_seen += 1
                        hdr.append("RFC Application" if app_seen > 1 else h)
                    else:
                        hdr.append(h)
                if sname not in tab_headers:
                    tab_headers[sname] = list(hdr)
                    tab_rows[sname] = []
                th = tab_headers[sname]
                th_low = [h.lower() for h in th]
                for h in hdr:
                    if h and h.lower() not in flat_h_low:
                        flat_h_low.add(h.lower())
                        flat_headers.append(h)

                col_map = {}
                for j, h in enumerate(hdr):
                    hl = h.lower()
                    if hl in th_low:
                        col_map[j] = th_low.index(hl)

                key_cols = [
                    i for i, h in enumerate(th_low)
                    if h in ("change type", "name", "change time", "source", "destination", "service", "services & applications", "action")
                ]
                for r in rows[1:]:
                    if not any(clean(x).strip() for x in r):
                        continue
                    aligned = [None] * len(th)
                    for j, pos in col_map.items():
                        if j < len(r):
                            aligned[pos] = r[j]
                    if key_cols:
                        dkey = tuple(clean(aligned[i]).strip() for i in key_cols)
                    else:
                        dkey = tuple(clean(x).strip() for x in aligned)
                    if dkey in seen_keys[sname]:
                        dups_skipped += 1
                        continue
                    seen_keys[sname].add(dkey)
                    tab_rows[sname].append((aligned, bname))
                    rec_map = {"firewall tab": sname}
                    for j, h in enumerate(hdr):
                        if h and j < len(r):
                            rec_map[h.lower()] = r[j]
                    rec_map["consolidated from"] = bname
                    flat_records.append(rec_map)
            files_read += 1
        finally:
            bk.close()

    if not flat_records:
        raise AuditError("No rule rows found in the consolidated files in: %s" % in_dir)

    if "consolidated from" not in flat_h_low:
        flat_headers.append("CONSOLIDATED FROM")

    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.date.today().strftime("%d-%m-%Y")
    outs = []

    if fmt in ("both", "multitab"):
        m_path = _free_name(
            os.path.join(out_dir, "Master_Consolidated_%s.xlsx" % stamp)
        )
        bk = Book()
        sum_ws = bk.sheet("Summary")
        title_block(
            sum_ws,
            "DXC Technology — Master Consolidated Firewall Changes",
            [
                "DXC Technology • Built by Ganesh A | Merged %d file(s) | Total rules: %d | Generated: %s"
                % (files_read, len(flat_records), datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))
            ],
        )
        sum_hdr = [
            "Firewall Tab",
            "Total Rules",
            "Risky Rules",
            "PIR ISSUE = YES",
            "PIR ISSUE = NO",
            "REVIEW",
            "N/A",
        ]
        sum_rows = []
        tot = collections.Counter()
        for tname, th in tab_headers.items():
            ws = bk.sheet(tname)
            out_hdr = th + ["CONSOLIDATED FROM"]
            fills = dict(
                (i, AUTOHEAD)
                for i, h in enumerate(out_hdr, 1)
                if h in AUTO_COLS or h in EXTRA or h == "CONSOLIDATED FROM"
            )
            header_row(ws, 1, out_hdr, fills)
            pir_i = next((i for i, h in enumerate(th) if h.strip().lower() == "pir issue"), None)
            rsk_i = next((i for i, h in enumerate(th) if h.strip().lower() == "risky rules"), None)
            c_yes = c_no = c_rev = c_na = c_rsk = 0
            for ri, (vals, bname) in enumerate(tab_rows[tname], 2):
                full_row = vals + [bname]
                for ci, val in enumerate(full_row, 1):
                    hn = out_hdr[ci - 1]
                    st = NORM
                    if hn in ("PIR ISSUE", "RISKY RULES"):
                        st = status_sty(val) or NORM
                    elif hn == "MERGED-RULE NOTE" and val:
                        st = YELLOW
                    ws.put(ri, ci, val, st)
                if pir_i is not None:
                    pv = clean(vals[pir_i]).strip().upper()
                    if pv == "YES":
                        c_yes += 1
                    elif pv == "NO":
                        c_no += 1
                    elif pv == "REVIEW":
                        c_rev += 1
                    elif pv == "N/A":
                        c_na += 1
                if rsk_i is not None and clean(vals[rsk_i]).strip().upper() == "YES":
                    c_rsk += 1
            for i, h in enumerate(out_hdr, 1):
                ws.widths[i] = WIDTHS.get(h.strip().lower(), 18)
            ws.freeze, ws.zoom = (2, 3), 90
            if tab_rows[tname]:
                ws.filter = "A1:%s%d" % (_colname(len(out_hdr)), len(tab_rows[tname]) + 1)
            row_s = [tname, len(tab_rows[tname]), c_rsk, c_yes, c_no, c_rev, c_na]
            sum_rows.append(row_s)
            for idx_k, k in enumerate(sum_hdr[1:], 1):
                tot[k] += row_s[idx_k]
        sum_rows.append(["Total"] + [tot[k] for k in sum_hdr[1:]])
        last_s = table(
            sum_ws,
            4,
            sum_hdr,
            sum_rows,
            [28, 12, 12, 16, 16, 12, 10],
            center_cols=range(2, 8),
            freeze=False,
            filt=False,
        )
        for ci in range(1, len(sum_hdr) + 1):
            sum_ws.restyle(
                last_s, ci, sty(bold=True, fill="D9E1F2", h="center" if ci > 1 else None)
            )
        sum_ws.fit = True
        bk.save(m_path)
        outs.append(m_path)

    if fmt in ("both", "flat"):
        f_xlsx = _free_name(
            os.path.join(out_dir, "Master_Flat_All_Rules_%s.xlsx" % stamp)
        )
        f_csv = _free_name(
            os.path.join(out_dir, "Master_Flat_All_Rules_%s.csv" % stamp)
        )
        bk2 = Book()
        ws2 = bk2.sheet("All_Rules_Combined")
        fills2 = dict(
            (i, AUTOHEAD)
            for i, h in enumerate(flat_headers, 1)
            if h in AUTO_COLS or h in EXTRA or h in ("Firewall Tab", "CONSOLIDATED FROM")
        )
        header_row(ws2, 1, flat_headers, fills2)
        with open(f_csv, "w", encoding="utf-8-sig", newline="") as cf:
            cw = csv.writer(cf)
            cw.writerow(flat_headers)
            for ri, rec in enumerate(flat_records, 2):
                out_r = [rec.get(h.lower(), "") for h in flat_headers]
                cw.writerow([csv_safe(v) for v in out_r])
                for ci, val in enumerate(out_r, 1):
                    hn = flat_headers[ci - 1]
                    st = status_sty(val) if hn in ("PIR ISSUE", "RISKY RULES") else NORM
                    ws2.put(ri, ci, val, st or NORM)
        for i, h in enumerate(flat_headers, 1):
            ws2.widths[i] = WIDTHS.get(h.strip().lower(), 18)
        ws2.freeze, ws2.zoom = (2, 3), 90
        ws2.filter = "A1:%s%d" % (_colname(len(flat_headers)), len(flat_records) + 1)
        bk2.save(f_xlsx)
        outs.extend([f_xlsx, f_csv])

    return {
        "files_read": files_read,
        "total_rules": len(flat_records),
        "dups_skipped": dups_skipped,
        "tabs": len(tab_headers),
        "records": flat_records,
    }, outs


def run_audit(
    algosec_paths,
    rfc_folder,
    out_dir,
    cfg=None,
    report_date=None,
    progress=None,
    smax_path=None,
    operator=None,
    record_job=True,
    overrides_path=None,
):
    cfg = cfg or load_config()

    def step(msg):
        log.info(msg)
        if progress:
            progress(msg)

    _gc_was = gc.isenabled()
    gc.disable()
    try:
        return _run_audit_inner(algosec_paths, rfc_folder, out_dir, cfg, report_date, smax_path, operator, record_job, overrides_path, step)
    finally:
        if _gc_was:
            gc.enable()


def _run_audit_inner(algosec_paths, rfc_folder, out_dir, cfg, report_date, smax_path, operator, record_job, overrides_path, step):
    ctx = AuditContext(cfg)
    if operator is not None and operator.strip():
        ctx.operator = operator.strip()
    elif not ctx.operator:
        ctx.operator = default_operator()
    skipped = []
    files = discover_reports(algosec_paths, skipped)
    for n in skipped:
        ctx.warn(
            "AlgoSec file %s skipped: only .xlsx/.xlsm is supported"
            " (open it in Excel and Save As .xlsx)." % n
        )
    if not files:
        raise AuditError(
            "No AlgoSec .xlsx files found in: %s"
            % ", ".join(algosec_paths)
        )
    step("Reading %d AlgoSec report(s)" % len(files))
    for p in files:
        try:
            ctx.reports.append(read_report(p))
        except AuditError as e:
            ctx.warn(str(e), "ERROR")
            log.error("%s", e)
    if not ctx.reports:
        raise AuditError(
            "None of the AlgoSec files could be read. First problem: %s"
            % ctx.warnings[0][1]
        )
    ctx.report_date = _parse_report_date(report_date, ctx.reports)
    step("Consolidating into tabs (HA rule)")
    ctx.tabs = build_tabs(ctx.reports, cfg)
    ctx.tab_headers = dict((t.name, t.headers) for t in ctx.tabs)
    ctx.rules = make_rules(ctx.tabs, cfg)
    if rfc_folder:
        step("Reading RFC port sheets")
        ctx.sheets, ctx.sheet_problems = load_rfc_folder(
            rfc_folder, cfg["rfc"]["filename_regex"], cfg["rfc"]
        )
        _check_rfc_dates(ctx)
    else:
        ctx.warn("No RFC folder given: every rule is REVIEW.", "WARN")
    step(
        "Checking %d rules against %d RFC sheet(s)"
        % (len(ctx.rules), len(ctx.sheets))
    )
    ctx.verdicts = dict(
        (r.uid, evaluate_rule(r, ctx.sheets, cfg)) for r in ctx.rules
    )
    ov_path = _resolve_overrides(cfg, overrides_path)
    ost = finalize_review(
        ctx, ov_path, (cfg.get("review") or {}).get("require_approval", True)
    )
    if ov_path:
        step(
            "Reviewer overrides: %d applied, %d pending approval, %d no"
            " longer match (rule changed)"
            % (len(ost["applied"]), len(ost["pending"]), len(ost["stale"]))
        )
        if ost["pending"]:
            ctx.warn(
                "%d reviewer override(s) are waiting for approval and were"
                " not applied." % len(ost["pending"]),
                "WARN",
            )
    ctx.rfc_results = evaluate_rfcs(ctx.sheets, ctx.rules, ctx.verdicts)
    ctx.duplicates = find_duplicates(ctx.rules)
    ctx.unexpected = find_unexpected(ctx.rules, ctx.verdicts)
    if smax_path:
        step(
            "Reading SMAX export for Title / RFC Owner / Asset Owner /"
            " Application / Expiry"
        )
        ctx.smax = load_smax(smax_path, cfg)
        for f, m in ctx.smax.problems:
            ctx.warn("SMAX file %s: %s" % (f, m), "WARN")
        seen = []
        for r in ctx.rules:
            for n in effective_rfcs(r, cfg):
                if n not in seen:
                    seen.append(n)
        lost = [n for n in seen if n not in ctx.smax.records]
        ctx.warn(
            "SMAX details found for %d of %d RFC(s)%s"
            % (
                len(seen) - len(lost),
                len(seen),
                (
                    (
                        "; not in the export: "
                        + ", ".join("RFC" + n for n in lost[:15])
                        + (" ..." if len(lost) > 15 else "")
                    )
                    if lost
                    else ""
                ),
            ),
            "WARN" if lost else "INFO",
        )
    ctx.owners = dict(
        (r.uid, asset_owner(r, ctx.sheets, cfg, ctx.smax))
        for r in ctx.rules
    )
    ctx.apps = dict(
        (r.uid, rule_application(r, ctx.sheets, cfg, ctx.smax))
        for r in ctx.rules
    )
    blank = sum(1 for r in ctx.rules if not ctx.owners[r.uid][0])
    if blank:
        ctx.warn(
            "Asset Owner is blank for %d of %d rule(s): no RFC sheet"
            " for them, or no owner written in it (see ASSET OWNER"
            " FROM)." % (blank, len(ctx.rules)),
            "WARN",
        )
    expected_tabs = [t["name"] for t in cfg["tabs"]]
    received_tabs = [t.name for t in ctx.tabs if t.name in expected_tabs and t.reports]
    missing_tabs = [n for n in expected_tabs if n not in received_tabs]
    ctx.coverage_summary = (len(received_tabs), len(expected_tabs), missing_tabs)
    if missing_tabs:
        ctx.warn(
            "Firewall coverage: %d of %d expected tab(s) received reports; missing: %s"
            % (len(received_tabs), len(expected_tabs), ", ".join(missing_tabs)),
            "WARN",
        )
    ctx.report_windows = sorted(set(
        ("%s to %s" % (rep.period[0].strftime("%Y-%m-%d"), rep.period[1].strftime("%Y-%m-%d")))
        if isinstance(rep.period, tuple) and len(rep.period) == 2
        else str(rep.period)
        for rep in ctx.reports if getattr(rep, "period", None)
    ))
    if len(ctx.report_windows) > 1:
        ctx.warn(
            "Multiple AlgoSec report windows detected: %s" % ", ".join(ctx.report_windows),
            "WARN",
        )
    ctx.input_custody = [_file_custody(rep.path, "AlgoSec") for rep in ctx.reports if getattr(rep, "path", "")]
    if rfc_folder:
        for s in sorted(ctx.sheets.values(), key=lambda x: x.number):
            for sp in (getattr(s, "all_paths", None) or [getattr(s, "path", "") or os.path.join(rfc_folder, s.filename)]):
                ctx.input_custody.append(_file_custody(sp, "RFC"))
    if smax_path:
        ctx.input_custody.append(_file_custody(smax_path, "SMAX"))
    if ov_path:
        ctx.input_custody.append(_file_custody(ov_path, "Overrides"))
    ctx.status = overall_status(ctx)
    os.makedirs(out_dir, exist_ok=True)
    stamp = ctx.report_date.strftime("%d-%m-%Y")
    daily_path = _free_name(
        os.path.join(out_dir, "Daily_Consolidated_%s.xlsx" % stamp)
    )
    audit_path = _free_name(
        os.path.join(out_dir, "RFC_Audit_Report_%s.xlsx" % stamp)
    )
    st_counts = collections.Counter(
        ctx.verdicts[r.uid].status for r in ctx.rules
    )
    job_entry = {
        "timestamp": ctx.run_time,
        "operator": ctx.operator or "(not set)",
        "report_date": stamp,
        "algosec_files": len(ctx.reports),
        "rfc_sheets": len(ctx.sheets),
        "rules": len(ctx.rules),
        "pir_yes": st_counts["YES"],
        "pir_no": st_counts["NO"],
        "review": st_counts["REVIEW"],
        "risky": sum(
            1 for r in ctx.rules if ctx.verdicts[r.uid].risky_rule
        ),
        "status": ctx.status,
        "outputs": [daily_path, audit_path],
        "overrides_applied": len(ctx.override_stats.get("applied", [])),
        "tool_pir_yes": sum(
            1 for r in ctx.rules if ctx.verdicts[r.uid].tool_status == "YES"
        ),
    }
    step("Writing the daily consolidated workbook")
    outs = [write_daily(ctx, daily_path)]
    step("Writing the RFC audit workbook")
    outs.append(write_audit(ctx, audit_path))
    try:
        ctx.backup_path = backup_audit_run(ctx, outs, out_dir)
        save_audit_sqlite(ctx, os.path.join(tool_dir(), "fwaudit_history.db"))
        job_entry["backup_zip"] = ctx.backup_path
    except OSError as e:
        ctx.backup_path = ""
        ctx.warn("Could not write automatic audit backup: %s" % e, "WARN")
    ctx.output_custody = [_file_custody(p, "Output") for p in outs]
    job_entry["tool_version"] = VERSION
    job_entry["config_hash"] = ctx.config_hash
    job_entry["firewall_coverage"] = "%d/%d" % (ctx.coverage_summary[0], ctx.coverage_summary[1])
    job_entry["input_hashes"] = [{"name": c["name"], "sha256": c["sha256"]} for c in ctx.input_custody]
    job_entry["output_hashes"] = [{"name": c["name"], "sha256": c["sha256"]} for c in ctx.output_custody]
    if record_job:
        ctx.job_history = append_job_log(job_entry)
    else:
        ctx.job_history = [job_entry]
    step("Done. Overall status: %s" % ctx.status)
    return ctx, outs


# === self-test ===
def _sample(folder):
    H = CONFIG["layout_headers"]["PA"]

    def row(name, s, d, svc, change="Added"):
        v = dict.fromkeys(H, "")
        v.update(
            {
                "Change Type": change + "\n ",
                "Name": name + "\n ",
                "Change Time": "Nov 08, 2026 09:10:00\n ",
                "Source": "H_%s:\n%s\n " % (s, s),
                "Destination": "H_%s:\n%s\n " % (d, d),
                "Service": svc + "\n ",
                "Action": "allow\n ",
                "Enable": "enabled\n ",
            }
        )
        return [v[h] for h in H]

    def algosec(name, rows):
        bk = Book()
        g = bk.sheet("GENERAL")
        g.raw(3, 1, "Total Number of Changes")
        g.raw(3, 2, str(len(rows) + 1))
        ws = bk.sheet("RULES")
        for c, h in enumerate(H, 1):
            ws.raw(2, c, h)
        for r, vals in enumerate(rows, 3):
            for c, x in enumerate(vals, 1):
                ws.raw(r, c, x)
        bk.sheet("POLICY OBJECTS").raw(3, 1, "Added\n ")
        bk.sheet("POLICY OBJECTS").raw(2, 1, "Change Type")
        bk.save(os.path.join(folder, name))

    def rfc(num, s, d, port, so="Mr. Asha Rao", do="Mr Vikram Shah"):
        bk = Book()
        ws = bk.sheet("Sheet1")
        ws.raw(2, 2, "Date")
        ws.raw(2, 6, datetime.date(2026, 11, 2))
        for c, t in (
            (1, "Sr. No."),
            (2, "Source"),
            (7, "Destination"),
            (13, "Port Type (UDP/TCP)"),
            (14, "Direction"),
        ):
            ws.raw(8, c, t)
        for c in (3, 8):
            ws.raw(9, c, "Server IP Address")
        ws.raw(9, 6, "Source Owner (CM or Above)")
        ws.raw(9, 10, "Destination Port")
        ws.raw(9, 12, "Dest. Server Owner (CM or Above)")
        for c, v in (
            (1, 1),
            (3, s),
            (6, so),
            (8, d),
            (10, port),
            (12, do),
            (13, "TCP"),
        ):
            ws.raw(10, c, v)
        bk.save(os.path.join(folder, "RFC_%s.xlsx" % num))

    tail = (
        "_vsys1_-_Changes_Summary_Report_Nov_08_2026_-_Nov_08_2026.xlsx"
    )
    one = row("RFC900000001", "10.1.1.5", "10.2.1.10", "TCP_443")
    algosec(
        "172_16_188_15" + tail,
        [
            one,
            row("RFC900000002-1", "10.1.2.5", "10.2.2.10", "TCP_1521"),
            row("RFC900000003", "10.1.3.5", "10.2.3.10", "TCP_22"),
            row("RFC900000004", "10.1.4.5", "10.2.4.10", "443-tcp"),
            row("Test-no-rfc", "10.1.6.5", "10.2.6.10", "TCP_8080"),
            row(
                "+ RFC900000005\n- RFC900000001\n ",
                "10.1.5.5",
                "10.2.5.10",
                "+ TCP_8443\n- TCP_8080\n ",
                "Edited",
            ),
            row(
                "RFC900000006",
                "172.16.53.165\n172.16.53.166",
                "172.17.52.196\n172.16.52.201",
                "TCP_13555",
            ),
            row(
                "RFC900000007",
                "172.16.60.10\n172.17.60.20",
                "172.16.70.100",
                "TCP_8443",
            ),
        ],
    )
    algosec(
        "172_16_188_16" + tail,
        [
            one,
            row("RFC900000002-1", "10.1.2.5", "10.2.2.11", "TCP_1521"),
        ],
    )
    for n, s, d, p in (
        ("900000001", "10.1.1.5", "10.2.1.10", "443"),
        ("900000002", "10.1.2.5", "10.2.2.10", "1522"),
        ("900000003", "10.1.3.5", "10.2.3.10", "22"),
        ("900000005", "10.1.5.5", "10.2.5.10", "8443"),
    ):
        same = "MR ASHA RAO" if n == "900000003" else "Mr Vikram Shah"
        rfc(n, s, d, p, do=same)
    # Two-row RFC (same source & port, different destinations) combined into 1 rule
    bk6 = Book()
    ws6 = bk6.sheet("Sheet1")
    ws6.raw(2, 2, "Date")
    ws6.raw(2, 6, datetime.date(2026, 11, 2))
    for c, t in ((1, "Sr. No."), (2, "Source"), (7, "Destination"), (13, "Port Type (UDP/TCP)")):
        ws6.raw(8, c, t)
    for c in (3, 8):
        ws6.raw(9, c, "Server IP Address")
    ws6.raw(9, 10, "Destination Port")
    ws6.raw(10, 1, 1); ws6.raw(10, 3, "172.16.53.165\n172.16.53.166"); ws6.raw(10, 8, "172.17.52.196"); ws6.raw(10, 10, "13555"); ws6.raw(10, 13, "TCP")
    ws6.raw(11, 1, 2); ws6.raw(11, 3, "172.16.53.165\n172.16.53.166"); ws6.raw(11, 8, "172.16.52.201"); ws6.raw(11, 10, "13555"); ws6.raw(11, 13, "TCP")
    bk6.save(os.path.join(folder, "RFC_900000006.xlsx"))
    # Two-row RFC (same destination & port, different sources) combined into 1 rule
    bk7 = Book()
    ws7 = bk7.sheet("Sheet1")
    ws7.raw(2, 2, "Date")
    ws7.raw(2, 6, datetime.date(2026, 11, 2))
    for c, t in ((1, "Sr. No."), (2, "Source"), (7, "Destination"), (13, "Port Type (UDP/TCP)")):
        ws7.raw(8, c, t)
    for c in (3, 8):
        ws7.raw(9, c, "Server IP Address")
    ws7.raw(9, 10, "Destination Port")
    ws7.raw(10, 1, 1); ws7.raw(10, 3, "172.16.60.10"); ws7.raw(10, 8, "172.16.70.100"); ws7.raw(10, 10, "8443"); ws7.raw(10, 13, "TCP")
    ws7.raw(11, 1, 2); ws7.raw(11, 3, "172.17.60.20"); ws7.raw(11, 8, "172.16.70.100"); ws7.raw(11, 10, "8443"); ws7.raw(11, 13, "TCP")
    bk7.save(os.path.join(folder, "RFC_900000007.xlsx"))


NETWORK_MODULES = (
    "socket",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "telnetlib",
    "requests",
    "ssl",
    "xmlrpc",
    "asyncio",
)



def run_qa_benchmark(cfg=None):
    """Run a 142-case synthetic Firewall Audit QA & Validation dataset covering 13 edge-case categories."""
    c = json.loads(json.dumps(cfg or CONFIG))
    by_cat = collections.OrderedDict()
    failures = []

    def qa(cat, name, cond, detail=""):
        st = by_cat.setdefault(cat, {"total": 0, "passed": 0, "failed": 0})
        st["total"] += 1
        if cond:
            st["passed"] += 1
        else:
            st["failed"] += 1
            failures.append("[%s] %s%s" % (cat, name, (" - " + detail) if detail else ""))

    def _ev(rname, ctype, act, s, d, p, lines_spec, enabled=True, removed=False, multi_rfc="last", s_unres=None, d_unres=None, p_unres=None, pol=None, ret_rule=False):
        r = Rule()
        r.tab, r.layout, r.name = "DC_Core", "PA", rname
        r.change_type, r.action, r.enabled = ctype, act, enabled
        r.chain = re.findall(r"(?<!\d)(\d{9})(?!\d)", rname)
        ar_s = parse_addr_cell(s)
        ar_d = parse_addr_cell(d)
        r.src = ar_s.ips
        r.dst = ar_d.ips
        r.src_unresolved = list(s_unres) if s_unres else ar_s.unresolved
        r.dst_unresolved = list(d_unres) if d_unres else ar_d.unresolved
        toks = [("tcp/" + t if (t.isdigit() or re.match(r"^\d+-\d+$", t)) else t) for t in (x.strip() for x in re.split(r"[,\n]+", p or "") if x.strip())]
        sv = parse_services(toks, c.get("named_services"))
        r.ports, r.ports_added, r.any_service, r.svc_tokens, r.svc_low = sv.ports, sv.ports, sv.any_service, toks, sv.low
        r.svc_unresolved = list(p_unres) if p_unres else sv.unresolved
        sheets = {}
        for spec in lines_spec:
            num, ls, ld, lp, ldir = spec[:5]
            ptype = spec[5] if len(spec) > 5 else c.get("named_services")
            sh = sheets.setdefault(num, RfcSheet(num, "RFC%s.xlsx" % num))
            ln = RfcLine()
            ln.sr = len(sh.lines) + 1
            ln.src, ln.dst = parse_ip_text(ls), parse_ip_text(ld)
            ln.ports, ln.unk_ports, _asm = parse_rfc_ports(lp or "", ptype)
            if len(spec) > 5:
                ln.ports_assumed_proto = _asm
            ln.direction = ldir
            sh.lines.append(ln)
        c_local = json.loads(json.dumps(c))
        c_local.setdefault("policy", {})["multi_rfc"] = multi_rfc
        c_local["policy"].update(pol or {})
        v_out = evaluate_rule(r, sheets, c_local)
        return (v_out, r) if ret_rule else v_out

    # 1. Known-good exact RFC implementations (12 cases)
    for i in range(1, 13):
        ip_s = "10.10.%d.1" % i
        ip_d = "10.20.%d.1" % i
        port_s = str(443 if i % 2 else 8443)
        v = _ev("RFC9100000%02d-1" % i, "Added", "Allow", ip_s, ip_d, port_s,
                [("9100000%02d" % i, ip_s, ip_d, "tcp/" + port_s, "uni")])
        qa("1. Known-Good Exact", "Exact match #%d" % i, v.status == "NO", v.status)

    # 2. Deliberately incorrect firewall rules (12 cases)
    for i in range(1, 5):
        v = _ev("RFC91000010%d-1" % i, "Added", "Allow", "10.10.1.%d" % i, "10.20.1.1", "443",
                [("91000010%d" % i, "10.10.9.%d" % i, "10.20.1.1", "tcp/443", "uni")])
        qa("2. Incorrect Rules", "Wrong source IP #%d" % i, v.status == "YES", v.status)
    for i in range(5, 9):
        v = _ev("RFC91000010%d-1" % i, "Added", "Allow", "10.10.1.1", "10.20.9.%d" % i, "443",
                [("91000010%d" % i, "10.10.1.1", "10.20.1.%d" % i, "tcp/443", "uni")])
        qa("2. Incorrect Rules", "Wrong dest IP #%d" % i, v.status == "YES", v.status)
    for i in range(9, 13):
        v = _ev("RFC9100001%02d-1" % i, "Added", "Allow", "10.10.1.1", "10.20.1.1", str(8000 + i),
                [("9100001%02d" % i, "10.10.1.1", "10.20.1.1", "tcp/443", "uni")])
        qa("2. Incorrect Rules", "Wrong port #%d" % i, v.status == "YES", v.status)

    # 3. Source & destination overlap / flow-based coverage edge cases (10 cases)
    for i in range(1, 6):
        ln_f = RfcLine()
        ln_f.sr, ln_f.src, ln_f.dst = i, parse_ip_text("10.1.%d.1, 10.1.%d.2" % (i, i)), parse_ip_text("10.2.%d.1, 10.2.%d.2" % (i, i))
        ln_f.ports = PortSet([("tcp", 443, 443)])
        r1 = Rule(); r1.src, r1.dst, r1.ports, r1.enabled = parse_ip_text("10.1.%d.1" % i), parse_ip_text("10.2.%d.1" % i), PortSet([("tcp", 443, 443)]), True
        r2 = Rule(); r2.src, r2.dst, r2.ports, r2.enabled = parse_ip_text("10.1.%d.2" % i), parse_ip_text("10.2.%d.2" % i), PortSet([("tcp", 443, 443)]), True
        cf = line_coverage("92000000%d" % i, ln_f, [r1, r2])
        qa("3. Overlap & Flow Edge", "Cross-product split rejected #%d" % i, cf.status == "Partially covered", cf.status)
    for i in range(6, 11):
        v = _ev("RFC92000001%d-1" % (i - 5), "Added", "Allow", "10.10.%d.0/24" % i, "10.20.1.5", "443",
                [("92000001%d" % (i - 5), "10.10.%d.0/25" % i, "10.20.1.5", "tcp/443", "uni")])
        qa("3. Overlap & Flow Edge", "Broader /24 than approved /25 flagged #%d" % i, v.status == "YES", v.status)

    # 4. Protocol mismatches (8 cases)
    for i in range(1, 9):
        v = _ev("RFC93000000%d-1" % i, "Added", "Allow", "10.10.1.%d" % i, "10.20.1.1", "udp/443" if i % 2 else "tcp/53",
                [("93000000%d" % i, "10.10.1.%d" % i, "10.20.1.1", "tcp/443" if i % 2 else "udp/53", "uni")])
        qa("4. Protocol Mismatch", "TCP/UDP mismatch #%d" % i, v.status == "YES", v.status)

    # 5. Port-range edge cases (10 cases)
    for i in range(1, 6):
        v = _ev("RFC94000000%d-1" % i, "Added", "Allow", "10.10.1.1", "10.20.1.1", "8080-8090",
                [("94000000%d" % i, "10.10.1.1", "10.20.1.1", "tcp/808%d" % i, "uni")])
        qa("5. Port-Range Edge", "Extra ports in range flagged #%d" % i, v.status == "YES", v.status)
    for i in range(6, 11):
        v = _ev("RFC94000001%d-1" % (i - 5), "Added", "Allow", "10.10.1.1", "10.20.1.1", "8080-8085",
                [("94000001%d" % (i - 5), "10.10.1.1", "10.20.1.1", "tcp/8080-8085", "uni")])
        qa("5. Port-Range Edge", "Exact port range match #%d" % i, v.status == "NO", v.status)

    # 6. Disabled rules (8 cases)
    for i in range(1, 9):
        ln_d = RfcLine()
        ln_d.sr, ln_d.src, ln_d.dst, ln_d.ports = i, parse_ip_text("10.1.1.%d" % i), parse_ip_text("10.2.2.1"), PortSet([("tcp", 443, 443)])
        rd = Rule(); rd.src, rd.dst, rd.ports, rd.enabled = ln_d.src, ln_d.dst, ln_d.ports, False
        cd = line_coverage("95000000%d" % i, ln_d, [rd])
        qa("6. Disabled Rules", "Disabled rule cannot be Covered #%d" % i, cd.status == "Partially covered", cd.status)

    # 7. Shadowed & duplicate rules (10 cases)
    for i in range(1, 11):
        r_broad = Rule(); r_broad.uid, r_broad.tab, r_broad.name, r_broad.action, r_broad.enabled = i * 2 - 1, "DC_Core", "Broad_%d" % i, "Allow", True
        r_broad.src, r_broad.dst, r_broad.ports = parse_ip_text("10.10.0.0/16"), parse_ip_text("10.20.0.0/16"), PortSet([("tcp", 443, 443)])
        r_narrow = Rule(); r_narrow.uid, r_narrow.tab, r_narrow.name, r_narrow.action, r_narrow.enabled = i * 2, "DC_Core", "Narrow_%d" % i, "Allow", True
        r_narrow.src, r_narrow.dst, r_narrow.ports = parse_ip_text("10.10.1.%d" % i), parse_ip_text("10.20.1.%d" % i), PortSet([("tcp", 443, 443)])
        sh_hit = (not (r_narrow.src - r_broad.src)) and (not (r_narrow.dst - r_broad.dst)) and (not (r_narrow.ports - r_broad.ports))
        qa("7. Shadowed & Duplicate", "Broad rule shadows narrow #%d" % i, sh_hit)

    # 8. Deleted and edited rules (10 cases)
    for i in range(1, 6):
        v = _ev("RFC96000000%d-1" % i, "Deleted", "Allow", "10.10.1.%d" % i, "10.20.1.1", "443", [], removed=True)
        qa("8. Deleted & Edited", "Removed rule returns N/A #%d" % i, v.status == "N/A", v.status)
    for i in range(6, 11):
        v = _ev("RFC96000001%d-1" % (i - 5), "Modified", "Allow", "10.10.1.%d" % i, "10.20.1.1", "443",
                [("96000001%d" % (i - 5), "10.10.1.%d" % i, "10.20.1.1", "tcp/443", "uni")])
        qa("8. Deleted & Edited", "Modified matching rule passes #%d" % i, v.status == "NO", v.status)

    # 9. Incomplete / unresolved RFC data (10 cases)
    for i in range(1, 6):
        v = _ev("RFC97000000%d-1" % i, "Added", "Allow", "10.10.1.%d" % i, "10.20.1.1", "443",
                [("97000000%d" % i, "10.10.1.%d" % i, "10.20.1.1", "tcp/443", "uni")],
                s_unres=["Unknown_Host_Obj_%d" % i])
        qa("9. Unresolved & Incomplete", "Unresolved source object flags REVIEW #%d" % i, v.status == "REVIEW", v.status)
    for i in range(6, 11):
        v = _ev("RFC97000001%d-1" % (i - 5), "Added", "Allow", "10.10.1.%d" % i, "10.20.1.1", "443", [])
        qa("9. Unresolved & Incomplete", "Missing RFC sheet flags REVIEW #%d" % i, v.status == "REVIEW", v.status)

    # 10. IPv4 and IPv6 combinations (8 cases)
    for i in range(1, 5):
        toks = ipv6_tokens("10.1.1.%d 2001:db8:%d::/48" % (i, i))
        qa("10. IPv4 & IPv6", "IPv6 CIDR token extracted #%d" % i, toks == ["2001:db8:%d::/48" % i], str(toks))
    for i in range(5, 9):
        toks = ipv6_tokens("fe80::%d/64" % i)
        qa("10. IPv4 & IPv6", "Link-local IPv6 detected #%d" % i, len(toks) == 1, str(toks))

    # 11. HA pair & completeness gate (12 cases)
    for i in range(1, 7):
        gctx = AuditContext(c)
        gctx.sheets = {"980000001": RfcSheet("980000001", "RFC980000001.xlsx")}
        v_ok = Verdict(); v_ok.status = "NO"
        gctx.verdicts = {0: v_ok}
        rep = AlgoSecReport("fw%d.xlsx" % i); rep.checksum_ok = False
        gctx.reports = [rep]
        gctx.coverage_summary = (1, 1, [])
        qa("11. HA & Completeness Gate", "Checksum mismatch blocks PASS #%d" % i, overall_status(gctx) == "INCOMPLETE")
    for i in range(7, 13):
        gctx = AuditContext(c)
        gctx.sheets = {"980000001": RfcSheet("980000001", "RFC980000001.xlsx")}
        v_ok = Verdict(); v_ok.status = "NO"
        gctx.verdicts = {0: v_ok}
        rep = AlgoSecReport("fw%d.xlsx" % i); rep.checksum_ok = True
        gctx.reports = [rep]
        gctx.coverage_summary = (1, 2, ["DR_Core"])
        qa("11. HA & Completeness Gate", "Missing firewall blocks PASS #%d" % i, overall_status(gctx) == "INCOMPLETE")

    # 12. Multi-RFC policy & ambiguous parsing (10 cases)
    for i in range(1, 6):
        v = _ev("RFC99000001%d_RFC99000002%d" % (i, i), "Added", "Allow", "10.10.1.%d" % i, "10.20.1.1", "443",
                [("99000001%d" % i, "10.99.9.9", "10.20.1.1", "tcp/443", "uni"),
                 ("99000002%d" % i, "10.10.1.%d" % i, "10.20.1.1", "tcp/443", "uni")],
                multi_rfc="last")
        qa("12. Multi-RFC Policy", "multi_rfc=last uses latest RFC #%d" % i, v.status == "NO", v.status)
    for i in range(6, 11):
        v = _ev("RFC99000003%d_RFC99000004%d" % (i - 5, i - 5), "Added", "Allow", "10.10.1.%d" % i, "10.20.1.1", "443",
                [("99000003%d" % (i - 5), "10.99.9.9", "10.20.1.1", "tcp/443", "uni"),
                 ("99000004%d" % (i - 5), "10.10.1.%d" % i, "10.20.1.1", "tcp/443", "uni")],
                multi_rfc="first", pol={"multi_rfc_fallback": "off"})
        qa("12. Multi-RFC Policy", "multi_rfc=first uses first RFC #%d" % i, v.status == "YES", v.status)

    # 13. Policy engine: cross-product, fallbacks, root cause (22 cases)
    CAT = "13. Policy Engine"
    for i in range(1, 5):
        # rule merges A->B:443 and C->D:22 into {A,C}->{B,D}:{443,22}
        v, rr = _ev("RFC9810000%02d-1" % i, "Added", "Allow",
                    "10.1.%d.1\n10.3.%d.3" % (i, i), "10.2.%d.2\n10.4.%d.4" % (i, i), "443, 22",
                    [("9810000%02d" % i, "10.1.%d.1" % i, "10.2.%d.2" % i, "tcp/443", "uni"),
                     ("9810000%02d" % i, "10.3.%d.3" % i, "10.4.%d.4" % i, "tcp/22", "uni")], ret_rule=True)
        qa(CAT, "Cross-product merge flagged YES #%d" % i, v.status == "YES", v.status)
        qa(CAT, "Cross-product root cause #%d" % i,
           classify_pir_cause(v, rr).startswith("Combined Flow"), classify_pir_cause(v, rr))
    for i in range(1, 3):
        # exact split of two RFC lines into one rule (no cross-product) stays NO
        v = _ev("RFC9820000%02d-1" % i, "Added", "Allow", "10.1.%d.1" % i, "10.2.%d.2\n10.4.%d.4" % (i, i), "443",
                [("9820000%02d" % i, "10.1.%d.1" % i, "10.2.%d.2" % i, "tcp/443", "uni"),
                 ("9820000%02d" % i, "10.1.%d.1" % i, "10.4.%d.4" % i, "tcp/443", "uni")])
        qa(CAT, "Legit combined lines stay NO #%d" % i, v.status == "NO", v.status)
    for i in range(1, 3):
        v = _ev("RFC98300000%d_RFC98300001%d" % (i, i), "Added", "Allow", "10.1.1.%d" % i, "10.2.2.2", "443",
                [("98300000%d" % i, "10.1.1.%d" % i, "10.2.2.2", "tcp/443", "uni"),
                 ("98300001%d" % i, "10.7.7.7", "10.2.2.2", "tcp/8443", "uni")])
        qa(CAT, "Approved in older RFC of name -> NO #%d" % i, v.status == "NO" and "multi_rfc_union" in v.policy_flags, v.status)
        v = _ev("RFC98400000%d_RFC98400001%d" % (i, i), "Added", "Allow", "10.1.1.%d" % i, "10.2.2.2", "443",
                [("98400000%d" % i, "10.1.1.%d" % i, "10.2.2.2", "tcp/443", "uni"),
                 ("98400001%d" % i, "10.7.7.7", "10.2.2.2", "tcp/8443", "uni")], pol={"multi_rfc_fallback": "off"})
        qa(CAT, "multi_rfc_fallback=off keeps YES #%d" % i, v.status == "YES", v.status)
    for i in range(1, 3):
        v = _ev("RFC98500000%d-1" % i, "Added", "Allow", "10.1.1.%d" % i, "10.2.2.2", "udp/514",
                [("98500000%d" % i, "10.1.1.%d" % i, "10.2.2.2", "514", "uni", "")])
        qa(CAT, "Blank RFC Port Type + UDP rule -> REVIEW #%d" % i, v.status == "REVIEW" and "protocol_unclear" in v.policy_flags, v.status)
        v, rr = _ev("RFC98600000%d-1" % i, "Added", "Allow", "10.1.1.%d" % i, "10.2.2.2", "udp/514",
                    [("98600000%d" % i, "10.1.1.%d" % i, "10.2.2.2", "514", "uni", "TCP")], ret_rule=True)
        qa(CAT, "Explicit TCP in RFC + UDP rule -> YES protocol #%d" % i,
           v.status == "YES" and classify_pir_cause(v, rr).startswith("Protocol Mismatch"), "%s/%s" % (v.status, classify_pir_cause(v, rr)))
    for i in range(1, 3):
        v = _ev("RFC98700000%d-1" % i, "Added", "Deny", "any", "10.2.2.%d" % i, "443",
                [("98700000%d" % i, "10.1.1.1", "10.2.2.%d" % i, "tcp/443", "uni")])
        qa(CAT, "Deny rule wider than RFC -> REVIEW #%d" % i, v.status == "REVIEW" and "deny_deviation" in v.policy_flags, v.status)
    v, rr = _ev("RFC988000001-1", "Added", "Allow", "10.9.9.9", "10.2.2.2", "443",
                [("988000001", "10.1.1.1", "10.2.2.2", "tcp/443", "uni")], ret_rule=True)
    qa(CAT, "Source-only deviation root cause", classify_pir_cause(v, rr) == "Source Mismatch", classify_pir_cause(v, rr))
    v, rr = _ev("RFC988000002-1", "Added", "Allow", "10.1.1.1", "10.9.9.9", "443",
                [("988000002", "10.1.1.1", "10.2.2.2", "tcp/443", "uni")], ret_rule=True)
    qa(CAT, "Destination-only deviation root cause", classify_pir_cause(v, rr) == "Destination Mismatch", classify_pir_cause(v, rr))

    total = sum(x["total"] for x in by_cat.values())
    passed = sum(x["passed"] for x in by_cat.values())
    failed = total - passed
    acc = (100.0 * passed / total) if total else 0.0
    lines = ["PolicyPulse Audit QA & Validation Benchmark", "=" * 46]
    for cat, st in by_cat.items():
        lines.append("  %-28s %3d/%3d passed" % (cat, st["passed"], st["total"]))
    lines.append("-" * 46)
    lines.append("Audit Decision Accuracy: %.1f%% (%d/%d passed, %d failed)" % (acc, passed, total, failed))
    if failures:
        lines.append("Failures:")
        lines.extend("  FAIL: " + x for x in failures[:20])
    return failed == 0, {"total": total, "passed": passed, "failed": failed, "accuracy_pct": round(acc, 2), "by_category": by_cat}, lines


def run_selftest():
    import shutil

    lines, fails = [], []

    def check(label, cond):
        lines.append("%s %s" % ("PASS" if cond else "FAIL", label))
        if not cond:
            fails.append(label)

    tmp = tempfile.mkdtemp(prefix="fwaudit_selftest_")
    try:
        _sample(tmp)
        ctx, outs = run_audit(
            [tmp],
            tmp,
            os.path.join(tmp, "out"),
            load_config(),
            report_date="08-11-2026",
            operator="selftest_user",
            record_job=False,
            overrides_path="",
        )
        by = dict((r.name, ctx.verdicts[r.uid]) for r in ctx.rules)
        check("two workbooks written", len(outs) == 2)
        check(
            "9 rules after HA rule (mirror dropped)",
            len(ctx.rules) == 9,
        )
        check("exact match is NO", by["RFC900000001"].status == "NO")
        check("wrong port is YES", by["RFC900000002-1"].status == "YES")
        check("risky port 22", by["RFC900000003"].risky_ports == ["22"])
        check(
            "no RFC sheet is REVIEW",
            by["RFC900000004"].status == "REVIEW",
        )
        check(
            "no RFC number is REVIEW",
            by["Test-no-rfc"].status == "REVIEW",
        )
        check(
            "Edited rule +/- markers", by["RFC900000005"].status == "NO"
        )
        check(
            "multi-row same-src/port combined dest is NO", by["RFC900000006"].status == "NO"
        )
        check(
            "multi-row same-dst/port combined src is NO", by["RFC900000007"].status == "NO"
        )
        res = dict((x.number, x) for x in ctx.rfc_results)
        check(
            "RFC with a bad rule",
            res["900000002"].pir == "PIR Deviation Found",
        )
        check(
            "GENERAL checksum OK",
            all(r.checksum_ok for r in ctx.reports),
        )
        check("overall status", ctx.status == "ATTENTION REQUIRED")
        own = dict((r.name, ctx.owners[r.uid][0]) for r in ctx.rules)
        both = "Source: Mr. Asha Rao | Destination: Mr Vikram Shah"
        check(
            "Asset Owner: source and destination from the RFC",
            own["RFC900000001"] == both,
        )
        check(
            "Asset Owner: same person on both sides shown once",
            own["RFC900000003"] == "Mr. Asha Rao",
        )
        check(
            "Asset Owner: blank when there is no RFC sheet",
            own["RFC900000004"] == "",
        )
        wb = XlsxBook(outs[0])
        trows = wb.rows("DC_Core")
        wb.close()
        ai, ni = trows[0].index("Asset Owner"), trows[0].index("Name")
        got = [
            clean(x[ai] if ai < len(x) else None)
            for x in trows[1:]
            if clean(x[ni]).strip() == "RFC900000001"
        ]
        check(
            "Asset Owner written into the daily workbook",
            got == [both],
        )
        pi = trows[0].index("PREPARED BY")
        check(
            "Operator written into PREPARED BY",
            clean(trows[1][pi]).strip() == "selftest_user",
        )
        for o in outs:
            with zipfile.ZipFile(o) as z:
                for n in z.namelist():
                    ET.fromstring(z.read(n))
        bk = XlsxBook(outs[1])
        check("audit workbook has the 8 sheets", len(bk.names()) >= 8)
        bk.close()
        # --- Regression tests for Bugs #1-#10 ---
        v_port = Verdict()
        v_port.lines_used = [("900000001", 1)]
        ap_ports = _approved(ctx, v_port, "port")
        check("Bug#1 _approved port returns PortSet", isinstance(ap_ports, PortSet) and ap_ports.contains(443))
        shutil.copy2(outs[0], os.path.join(tmp, "out", "Daily_Consolidated_08-11-2026_2.xlsx"))
        mres, _mouts = merge_consolidated_folder(os.path.join(tmp, "out"), os.path.join(tmp, "out", "master"), fmt="both")
        check("Bug#2 consolidator skips RFC_Audit_Report & dedups", mres["files_read"] == 2 and mres["total_rules"] == 9 and mres["dups_skipped"] == 9)
        check("Bug#3 PA daily header has no duplicate Application", trows[0].count("Application") == 1 and "RFC Application" in trows[0])
        exp_ctx = AuditContext(ctx.cfg)
        exp_ctx.report_date = datetime.date(2026, 11, 8)
        r_exp = Rule()
        r_exp.uid, r_exp.tab, r_exp.name, r_exp.chain = 0, "DC_Core", "RFC900000001", ["900000001"]
        r_exp.src, r_exp.dst = parse_ip_text("10.1.1.1"), parse_ip_text("10.2.2.2")
        r_exp.ports, r_exp.svc_tokens = PortSet([("tcp", 443, 443)]), ["443"]
        exp_ctx.rules = [r_exp]
        exp_ctx.owners = {0: ("Asset Owner X", "RFC900000001")}
        exp_ctx.smax = SmaxData()
        exp_ctx.smax.records["900000001"] = {"rfc_owner": "alice@dxc.com", "expiry": "2026-11-01 10:30:00", "title": "Temp"}
        exp_p = os.path.join(tmp, "out", "Expiry_Test.xlsx")
        export_expiry_cleanup_xlsx(exp_ctx, exp_p)
        ewb = XlsxBook(exp_p)
        erows = ewb.rows("Owner Summary")
        ewb.close()
        check("Bug#4 expiry cleanup groups by rfc_owner", any(clean(r[0]) == "alice@dxc.com" for r in erows))
        r_multi = Rule()
        r_multi.tab, r_multi.name, r_multi.chain = "DC_Core", "RFC900000001_RFC999999999", ["900000001", "999999999"]
        r_multi.src, r_multi.dst = parse_ip_text("10.1.1.1"), parse_ip_text("10.2.2.2")
        r_multi.ports, r_multi.svc_tokens = PortSet([("tcp", 443, 443)]), ["443"]
        r_multi.change_type, r_multi.action, r_multi.any_service = "Added", "Allow", False
        r_multi.desc_rfcs = []
        v_multi = evaluate_rule(r_multi, ctx.sheets, ctx.cfg)
        check("Bug#5 multi_rfc=last requires last RFC sheet", v_multi.status == "REVIEW" and v_multi.needed == "999999999")
        ha_dir = os.path.join(tmp, "ha_test")
        os.makedirs(ha_dir, exist_ok=True)
        h_pa = CONFIG["layout_headers"]["PA"]
        def _mk_ha_rep(fname, rname):
            bk_ha = Book()
            ws_ha = bk_ha.sheet("RULES")
            ws_ha.put(1, 1, "Changes Summary Report")
            for ci, hn in enumerate(h_pa, 1):
                ws_ha.put(3, ci, hn)
            vals = dict.fromkeys(h_pa, "")
            vals.update({"Change Type": "Added", "Name": rname, "Source": "10.1.1.1", "Destination": "10.2.2.2", "Service": "443", "Action": "Allow", "Enable": "Enabled"})
            for ci, hn in enumerate(h_pa, 1):
                ws_ha.put(4, ci, vals[hn])
            fp_ha = os.path.join(ha_dir, fname)
            bk_ha.save(fp_ha)
            return read_report(fp_ha)
        rep_p = _mk_ha_rep("172.16.188.15 - Changes Summary Report Oct 17 2026 - Oct 17 2026.xlsx", "RFC900000001")
        rep_s = _mk_ha_rep("172.16.188.16 - Changes Summary Report Oct 17 2026 - Oct 17 2026.xlsx", "RFC900000001")
        ha_tabs = build_tabs([rep_s, rep_p], ctx.cfg)
        dc_tab = next(t for t in ha_tabs if t.name == "DC_Core")
        check("Bug#6 HA dotted primary dedups partner", len(dc_tab.rows) == 1 and dc_tab.rows[0].origin == "primary" and dc_tab.ha_stats["mirrors_dropped"] == 1)
        pa_res = parse_addr_cell("H_10.1.1.1:\n10.1.1.1\nGRP_Servers")
        check("Bug#7 parse_addr_cell captures lone unresolved object", "GRP_Servers" in pa_res.unresolved)
        check("Bug#8 expiry_status parses timestamp string", expiry_status("2026-11-01 10:30:00", datetime.date(2026, 11, 8)) == "EXPIRED" and expiry_status("Nov 01, 2026 10:30 AM", datetime.date(2026, 11, 8)) == "EXPIRED")
        r_deny = Rule()
        r_deny.tab, r_deny.name, r_deny.change_type, r_deny.action = "DC_Core", "Cleanup", "Added", "Drop"
        r_deny.src, r_deny.dst, r_deny.ports, r_deny.any_service = IPSet.any(), IPSet.any(), PortSet([("tcp", 23, 23)]), False
        check("Bug#9 risky skips deny rules", risky(r_deny, ctx.cfg) == [])
        check("Bug#10 csv_safe escapes formula prefixes", csv_safe("+ RFC900000005") == "'+ RFC900000005" and csv_safe("- TCP_8080") == "'- TCP_8080")
        v_en, _ = run_pir_test_case("RFC900000006", "Added", "Allow", "10.1.1.1", "10.2.2.2, 10.2.2.3", "443", [("900000006", 1, "10.1.1.1", "10.2.2.2", "tcp/443"), ("900000006", 2, "10.1.1.1", "10.2.2.3", "tcp/443")], ctx.cfg)
        strict_cfg = json.loads(json.dumps(ctx.cfg))
        strict_cfg["policy"]["combined_row_grouping"] = "strict"
        v_st, _ = run_pir_test_case("RFC900000006", "Added", "Allow", "10.1.1.1", "10.2.2.2, 10.2.2.3", "443", [("900000006", 1, "10.1.1.1", "10.2.2.2", "tcp/443"), ("900000006", 2, "10.1.1.1", "10.2.2.3", "tcp/443")], strict_cfg)
        check("PIR control combined_row_grouping enabled vs strict", v_en.status == "NO" and v_st.status == "YES")
        rem_cfg = json.loads(json.dumps(ctx.cfg))
        rem_cfg["policy"]["removed_rules"] = "check"
        v_rem, _ = run_pir_test_case("RFC900000001", "Removed", "Allow", "10.1.1.1", "10.2.2.2", "443", [("900000001", 1, "10.1.1.1", "10.2.2.2", "tcp/443")], rem_cfg)
        check("PIR control removed_rules=check evaluates rule", v_rem.status == "NO")
        check("Evidence config_hash & coverage_summary populated", len(ctx.config_hash) == 16 and ctx.coverage_summary[1] == len(ctx.cfg["tabs"]) and ctx.coverage_summary[0] >= 1)
        check("Evidence input & output SHA-256 custody recorded", bool(ctx.input_custody) and all(len(c["sha256"]) == 64 for c in ctx.input_custody) and len(ctx.output_custody) == 2 and all(len(c["sha256"]) == 64 for c in ctx.output_custody))
        chk_wb = XlsxBook(outs[1])
        chk_rows = chk_wb.rows("Checks")
        chk_wb.close()
        check("Evidence Checks sheet includes Chain of Custody", any(any("Chain of Custody" in clean(cell) for cell in row) for row in chk_rows))
        ev_json = os.path.join(tmp, "out", "Evidence_Test.json")
        export_compliance_json(ctx, ev_json, "all")
        with open(ev_json, "r", encoding="utf-8") as ef:
            ev_data = json.load(ef)
        check("Evidence JSON includes chain_of_custody & config_hash", ev_data.get("config_hash") == ctx.config_hash and len(ev_data.get("chain_of_custody", {}).get("outputs", [])) == 2)
        # IP range, short range, spacing, object-colon, and netmask PIR verification
        rng_variants = [
            "172.16.126.58-172.16.126.59",
            "172.16.126.58 - 172.16.126.59",
            "172.16.126.58 -172.16.126.59",
            "172.16.126.58- 172.16.126.59",
            "172.16.126.58-59",
            "172.16.126.58 - 59",
            "172.16.126.58 -59",
            "172.16.126.58- 59",
        ]
        want_rng = IPSet([(ip2i("172.16.126.58"), ip2i("172.16.126.59"))])
        check("All IP range & short-range spacing variants parse identically", all(parse_ip_text(rv) == want_rng for rv in rng_variants))
        ar_rng = parse_addr_cell("R_172.16.126.58-59:\n172.16.126.58 - 172.16.126.59")
        check("AlgoSec R_IP-range object + spaced range parses 2 IPs with 0 unresolved", ar_rng.ips == want_rng and not ar_rng.unresolved)
        check("Dotted netmask 172.16.126.0/255.255.255.0 parses /24", parse_ip_text("172.16.126.0/255.255.255.0").count() == 256)
        v_rng_ok, _ = run_pir_test_case("RFC900000088-1", "Added", "Allow", "R_172.16.126.58-59:\n172.16.126.58 - 172.16.126.59", "10.20.1.1", "443", [("900000088", 1, "172.16.126.58-59", "10.20.1.1", "tcp/443")], ctx.cfg)
        v_rng_bad, _ = run_pir_test_case("RFC900000088-2", "Added", "Allow", "172.16.126.58 - 172.16.126.59", "10.20.1.1", "443", [("900000088", 1, "172.16.126.58", "10.20.1.1", "tcp/443")], ctx.cfg)
        check("PIR engine matches spaced range to short range (NO) and flags extra .59 (YES)", v_rng_ok.status == "NO" and v_rng_bad.status == "YES")
        check("CIDR with space before slash parses full subnet", parse_ip_text("10.255.24.0 /22").count() == 1024)
        p_lbl, unk_lbl, _ = parse_rfc_ports("SNMP (161), Reverse DNS (53)", "udp")
        sv_kv, _u_kv, _ = parse_rfc_ports("ssh=22, smtp = 25, telnet = 23, http = 80, https =443, DNS=53")
        check(
            "Service text=port (ssh=22, smtp=25, telnet=23, http=80, https=443, DNS=53) resolves cleanly",
            not _u_kv and sv_kv.contains(22, "tcp") and sv_kv.contains(25, "tcp") and sv_kv.contains(23, "tcp")
            and sv_kv.contains(80, "tcp") and sv_kv.contains(443, "tcp") and sv_kv.contains(53, "tcp") and sv_kv.contains(53, "udp"),
        )
        v_svc_ok, _ = run_pir_test_case("RFC900000089-1", "Added", "Allow", "10.10.1.1", "10.20.1.1", "ssh=22\nDNS=53", [("900000089", 1, "10.10.1.1", "10.20.1.1", "tcp/22, tcp/53, udp/53")], ctx.cfg)
        v_svc_bad, _ = run_pir_test_case("RFC900000089-2", "Added", "Allow", "10.10.1.1", "10.20.1.1", "telnet = 23", [("900000089", 1, "10.10.1.1", "10.20.1.1", "https=443")], ctx.cfg)
        check("PIR engine matches text=port services (NO) and flags mismatch (YES)", v_svc_ok.status == "NO" and v_svc_bad.status == "YES")
        check("RFC ports parse parenthesized labels", p_lbl.contains(161) and p_lbl.contains(53) and not unk_lbl)
        smax_js = build_smax_browser_script(["220013247"])
        check("SMAX browser downloader script builds cleanly", "220013247" in smax_js and "ChangeAttachments" in smax_js and "frs/file-list" in smax_js)
        scmd = smax_fetch_command(["220013247"], tmp, ctx.cfg, "ga43")
        check("SMAX fetch command builds cleanly", "--stdin-pw" in scmd and "220013247" in scmd and "246334335" in scmd)
        mp_dir = os.path.join(tmp, "rfc_multipart")
        os.makedirs(mp_dir, exist_ok=True)
        for part_i, port_v in ((1, "80"), (2, "443"), (3, "8080")):
            bk_mp = Book()
            ws_mp = bk_mp.sheet("Port Sheet")
            ws_mp.put(1, 1, "Sr. No."); ws_mp.put(1, 2, "Source"); ws_mp.put(1, 7, "Destination")
            ws_mp.put(2, 1, "Sr. No."); ws_mp.put(2, 2, "Server IP Address"); ws_mp.put(2, 7, "Server IP Address"); ws_mp.put(2, 10, "Destination Port"); ws_mp.put(2, 13, "Pot Type")
            ws_mp.put(3, 1, part_i); ws_mp.put(3, 2, "10.1.1.1"); ws_mp.put(3, 7, "10.2.2.2"); ws_mp.put(3, 10, port_v); ws_mp.put(3, 13, "tcp")
            bk_mp.save(os.path.join(mp_dir, "RFC245677789_%d.xlsx" % part_i))
        mp_sheets, mp_probs = load_rfc_folder(mp_dir)
        mp_sh = mp_sheets.get("245677789")
        check("Multi-part RFC_1/_2/_3 merge as single RFC", mp_sh is not None and len(mp_sh.lines) == 3 and len(getattr(mp_sh, "all_paths", [])) == 3 and not mp_probs)
        extless_dir = os.path.join(tmp, "rfc_extless")
        os.makedirs(extless_dir, exist_ok=True)
        bk_el = Book()
        ws_el = bk_el.sheet("Port Sheet")
        ws_el.put(1, 1, "Sr. No."); ws_el.put(1, 2, "Source"); ws_el.put(1, 7, "Destination")
        ws_el.put(2, 1, "Sr. No."); ws_el.put(2, 2, "Server IP Address"); ws_el.put(2, 7, "Server IP Address"); ws_el.put(2, 10, "Destination Port"); ws_el.put(2, 13, "Pot Type")
        ws_el.put(3, 1, 1); ws_el.put(3, 2, "10.1.1.1"); ws_el.put(3, 7, "10.2.2.2"); ws_el.put(3, 10, "443"); ws_el.put(3, 13, "tcp")
        bk_el.save(os.path.join(extless_dir, "RFC255664422"))
        el_sheets, el_probs = load_rfc_folder(extless_dir)
        xls_html_p = os.path.join(tmp, "RFC255664433.xls")
        with open(xls_html_p, "w", encoding="utf-8") as xf:
            xf.write("<html><body><table><tr><th>Sr. No.</th><th>Source IP</th><th>Destination IP</th><th>Port</th><th>Protocol</th></tr>"
                     "<tr><td>1</td><td>10.88.1.1</td><td>10.99.1.1</td><td>443</td><td>TCP</td></tr></table></body></html>")
        sh_xls = read_rfc_sheet(xls_html_p, number="255664433")
        check("HTML-disguised .xls auto-converts and loads RFC lines", len(sh_xls.lines) == 1 and sh_xls.lines[0].ports.contains(443, "tcp"))
        check("Extensionless RFC255664422 loads like .xlsx", "255664422" in el_sheets and len(el_sheets["255664422"].lines) == 1 and not el_probs)
        # --- v2.6 reviewer overrides / confidence / explain ---
        rb = dict((r.name, r) for r in ctx.rules)
        ov_file = os.path.join(tmp, "overrides.json")
        ovs = [
            new_override(rb["RFC900000002-1"], "NO", OVERRIDE_REASONS[0],
                         "Port 1521 approved in RFC900000099", "analyst1", "approved"),
            new_override(rb["Test-no-rfc"], "NO", OVERRIDE_REASONS[-2], "", "analyst1"),
            new_override(rb["RFC900000004"], "NO", OVERRIDE_REASONS[3], "",
                         "analyst1", "approved", expires="01-01-2026"),
        ]
        stale = new_override(rb["RFC900000003"], "NO", OVERRIDE_REASONS[0], "", "analyst1", "approved")
        stale["fingerprint"] = "0" * 24
        ovs.append(stale)
        save_overrides({"version": 1, "overrides": ovs}, ov_file)
        ctx2, outs2 = run_audit([tmp], tmp, os.path.join(tmp, "out_ov"), load_config(),
                                report_date="08-11-2026", operator="selftest_user",
                                record_job=False, overrides_path=ov_file)
        by2 = dict((r.name, ctx2.verdicts[r.uid]) for r in ctx2.rules)
        check("override approved: tool YES kept, final NO",
              by2["RFC900000002-1"].tool_status == "YES" and by2["RFC900000002-1"].status == "NO")
        check("override proposed only: not applied (maker-checker)",
              by2["Test-no-rfc"].status == "REVIEW" and len(ctx2.override_stats["pending"]) == 1)
        check("override expired: not applied", by2["RFC900000004"].status == "REVIEW"
              and len(ctx2.override_stats["expired"]) == 1)
        check("override on changed rule: not applied (stale)",
              by2["RFC900000003"].status == by2["RFC900000003"].tool_status
              and by2["RFC900000003"].override is None
              and any(r.name == "RFC900000003" for r, _ in ctx2.override_stats["stale"]))
        check("fingerprint stable across runs",
              rule_fingerprint(rb["RFC900000001"]) == ctx2.verdicts[[r for r in ctx2.rules if r.name == "RFC900000001"][0].uid].fingerprint)
        check("confidence set on every rule", all(ctx2.verdicts[r.uid].confidence for r in ctx2.rules))
        check("confidence High for exact match, Low for no RFC",
              by2["RFC900000001"].confidence == "High" and by2["Test-no-rfc"].confidence == "Low")
        ex = explain_verdict(rb["RFC900000002-1"], ctx.verdicts[rb["RFC900000002-1"].uid])
        check("explain shows failing port step", any(s == "Ports requested in RFC" and res == "FAIL" for s, res, _ in ex))
        js = json.dumps(results_to_dict(ctx2), default=str)
        check("results export is JSON", '"rules"' in js and '"evidence"' in js)
        ab2 = XlsxBook([o for o in outs2 if "RFC_Audit" in o][0])
        check("audit workbook has Reviewer Overrides sheet", "Reviewer Overrides" in ab2.names())
        ab2.close()
        check("overrides file in chain of custody", any(c.get("role") == "Overrides" for c in ctx2.input_custody))
        # --- v2.6 RFC reader robustness ---
        rr_dir = os.path.join(tmp, "rfc_robust")
        os.makedirs(rr_dir, exist_ok=True)
        # (a) merged group headers, synonyms, merged Sr over two data rows
        bk_m = Book()
        w = bk_m.sheet("Port Details")
        w.put(1, 1, "S.No"); w.merge(1, 1, 2, 1)
        w.put(1, 2, "Source Details"); w.merge(1, 2, 1, 5)
        w.put(1, 6, "Destination Details"); w.merge(1, 6, 1, 10)
        w.put(2, 2, "Server Name"); w.put(2, 3, "IP Address"); w.put(2, 4, "Owner")
        w.put(2, 6, "Server Name"); w.put(2, 7, "IP Address"); w.put(2, 8, "Port No."); w.put(2, 9, "Protocol"); w.put(2, 10, "Owner")
        w.put(3, 1, 1); w.merge(3, 1, 4, 1)
        w.put(3, 3, "10.10.1.1"); w.put(3, 7, "10.20.1.1"); w.put(3, 8, "443"); w.put(3, 9, "TCP"); w.put(3, 4, "Asha")
        w.put(4, 3, "10.10.1.2"); w.put(4, 7, "10.20.1.1"); w.put(4, 8, "443"); w.put(4, 9, "TCP")
        w.put(5, 1, 2); w.put(5, 3, "10.10.1.3"); w.put(5, 7, "10.20.1.9"); w.put(5, 8, "1521"); w.put(5, 9, "TCP")
        bk_m.save(os.path.join(rr_dir, "RFC300000001.xlsx"))
        # (b) three-row header (Source > Server > IP Address)
        bk_3 = Book()
        w = bk_3.sheet("RFC")
        w.put(1, 1, "Sr. No."); w.put(1, 2, "Source"); w.merge(1, 2, 1, 3); w.put(1, 4, "Destination"); w.merge(1, 4, 1, 6)
        w.put(2, 2, "Server"); w.put(2, 4, "Server")
        w.put(3, 2, "IP Address"); w.put(3, 4, "IP Address"); w.put(3, 5, "Destination Port"); w.put(3, 6, "Port Type")
        w.put(4, 1, 1); w.put(4, 2, "10.30.0.0/24"); w.put(4, 4, "10.40.0.5"); w.put(4, 5, "22"); w.put(4, 6, "tcp")
        bk_3.save(os.path.join(rr_dir, "RFC300000002.xlsx"))
        # (c) single-row header, no Sr column, plus Instructions sheet and 2nd port sheet
        bk_s = Book()
        ins = bk_s.sheet("Instructions")
        ins.put(1, 1, "Source IP"); ins.put(1, 2, "Destination IP"); ins.put(1, 3, "Port")
        ins.put(2, 1, "0.0.0.0/0"); ins.put(2, 2, "0.0.0.0/0"); ins.put(2, 3, "1-65535")
        w = bk_s.sheet("DC")
        w.put(1, 1, "Source IP"); w.put(1, 2, "Destination IP"); w.put(1, 3, "Destination Port"); w.put(1, 4, "Protocol")
        w.put(2, 1, "10.50.0.1"); w.put(2, 2, "10.60.0.1"); w.put(2, 3, "8443"); w.put(2, 4, "TCP")
        w2 = bk_s.sheet("DR")
        w2.put(1, 1, "Source IP"); w2.put(1, 2, "Destination IP"); w2.put(1, 3, "Destination Port"); w2.put(1, 4, "Protocol")
        w2.put(2, 1, "10.51.0.1"); w2.put(2, 2, "10.61.0.1"); w2.put(2, 3, "8443"); w2.put(2, 4, "TCP")
        bk_s.save(os.path.join(rr_dir, "RFC300000003.xlsx"))
        # (d) unreadable layout mapped by a template; IPv6 in the RFC
        bk_t = Book()
        w = bk_t.sheet("Form")
        w.put(5, 1, "#"); w.put(5, 2, "From"); w.put(5, 3, "To"); w.put(5, 4, "Svc")
        w.put(6, 1, 1); w.put(6, 2, "10.70.0.1, 2001:db8::1"); w.put(6, 3, "10.80.0.1"); w.put(6, 4, "53/udp")
        bk_t.save(os.path.join(rr_dir, "RFC300000004.xlsx"))
        rcfg = {"templates": [{"name": "Form", "file_regex": "300000004", "sheet": "^Form$",
                               "header_row": 5, "columns": {"sr": "A", "src_ip": "B", "dst_ip": "C", "port": "D"}}]}
        no_tpl, no_tpl_probs = load_rfc_folder(rr_dir)
        rr, rr_probs = load_rfc_folder(rr_dir, rfc_cfg=rcfg)
        a = rr.get("300000001")
        check("RFC merged headers + synonyms read",
              a is not None and len(a.lines) == 3 and a.lines[1].sr == 1
              and a.lines[0].src.overlaps(IPSet([(ip2i("10.10.1.1"), ip2i("10.10.1.1"))]))
              and a.lines[2].sr == 2 and a.lines[2].ports.contains(1521, "tcp"))
        check("RFC merged owner column read", a is not None and "Asha" in " ".join(a.lines[0].src_owners))
        bk_cont = Book()
        wc = bk_cont.sheet("Port Sheet")
        wc.put(1, 1, "Source IP"); wc.put(1, 2, "Destination IP"); wc.put(1, 3, "Port"); wc.put(1, 4, "Protocol")
        wc.put(2, 1, "10.10.1.5"); wc.put(2, 2, "10.20.1.1"); wc.put(2, 3, "443"); wc.put(2, 4, "TCP")
        wc.put(3, 1, ""); wc.put(3, 2, "10.20.1.2"); wc.put(3, 3, "same"); wc.put(3, 4, "")
        cont_p = os.path.join(tmp, "RFC300000099.xlsx")
        bk_cont.save(cont_p)
        sh_cont = read_rfc_sheet(cont_p)
        check("Unmerged blank & 'same' continuation rows inherit Source & Port",
              len(sh_cont.lines) == 2 and sh_cont.lines[1].src == sh_cont.lines[0].src
              and sh_cont.lines[1].dst.overlaps(parse_ip_text("10.20.1.2"))
              and sh_cont.lines[1].ports.contains(443, "tcp"))
        b = rr.get("300000002")
        check("RFC three-row header read", b is not None and len(b.lines) == 1 and b.lines[0].ports.contains(22, "tcp"))
        c = rr.get("300000003")
        check("RFC single-row header, auto Sr, two sheets, sample sheet skipped",
              c is not None and len(c.lines) == 2 and sorted(c.sheets) == ["DC", "DR"]
              and not any(l.src.is_any() for l in c.lines))
        d = rr.get("300000004")
        check("RFC template maps unreadable layout", d is not None and len(d.lines) == 1 and d.lines[0].ports.contains(53, "udp"))
        check("RFC without template reports the problem", "300000004" not in no_tpl and any("RFC300000004" in n for n, _ in no_tpl_probs))
        check("RFC IPv6 flagged, not dropped", d is not None and any("IPv6" in x for x in d.warnings))
        check("IPv6 tokens found", ipv6_tokens("10.1.1.1 2001:db8::/32 aa:bb:cc:dd:ee:ff") == ["2001:db8::/32"])
        check("expiry warning days configurable", expiry_status("2026-11-30", datetime.date(2026, 11, 1), warn_days=60).startswith("EXPIRING") and expiry_status("2026-11-30", datetime.date(2026, 11, 1), warn_days=10) == "ACTIVE")
        re_outs = reexport_with_overrides(ctx, os.path.join(tmp, "out_reexp"), overrides_path=ov_file)
        re_wb = XlsxBook(re_outs[0])
        re_rows = re_wb.rows("DC_Core")
        re_wb.close()
        pi_i, nm_i = re_rows[0].index("PIR ISSUE"), re_rows[0].index("Name")
        re_verdicts = [clean(x[pi_i]).strip() for x in re_rows[1:] if clean(x[nm_i]).strip() == "RFC900000002-1"]
        check("reexport_with_overrides updates Daily Consolidated workbook", "NO" in re_verdicts)
        dec_dir = os.path.join(tmp, "decom_test")
        os.makedirs(dec_dir, exist_ok=True)
        bk_dc = Book()
        ws_dc = bk_dc.sheet("RULES")
        h_pa = CONFIG["layout_headers"]["PA"]
        for ci, hn in enumerate(h_pa, 1):
            ws_dc.put(2, ci, hn)
        r_del = dict.fromkeys(h_pa, "")
        r_del.update({"Change Type": "Added", "Name": "Decom_Only_Src", "Source": "10.99.1.5", "Destination": "10.200.1.1", "Service": "443", "Action": "Allow", "Enable": "Enabled"})
        r_edt = dict.fromkeys(h_pa, "")
        r_edt.update({"Change Type": "Added", "Name": "Decom_Shared_Dst", "Source": "10.10.1.1", "Destination": "10.99.1.5\n10.200.1.2", "Service": "80", "Action": "Allow", "Enable": "Enabled"})
        for ri, rv in enumerate((r_del, r_edt), 3):
            for ci, hn in enumerate(h_pa, 1):
                ws_dc.put(ri, ci, rv[hn])
        bk_dc.save(os.path.join(dec_dir, "172_16_188_15_vsys1_-_Policy.xlsx"))
        dres = scan_decommission_ips([dec_dir], "10.99.1.5\n10.99.1.99", ctx.cfg)
        d_by_n = dict((m["rule_name"], m) for m in dres["matches"])
        check("IP Decom detects Source DELETE vs Destination EDIT",
              len(dres["matches"]) == 2
              and d_by_n["Decom_Only_Src"]["match_side"] == "Source"
              and d_by_n["Decom_Only_Src"]["rfc_action"] == "DELETE ENTIRE RULE"
              and d_by_n["Decom_Shared_Dst"]["match_side"] == "Destination"
              and d_by_n["Decom_Shared_Dst"]["rfc_action"].startswith("EDIT"))
        dec_xlsx = os.path.join(tmp, "out", "Decom_Test.xlsx")
        export_decom_xlsx(dres, dec_xlsx)
        dwb = XlsxBook(dec_xlsx)
        check("IP Decom workbook has 3 RFC sheets", "RFC Decommission Detail" in dwb.names() and "IP Hit Matrix" in dwb.names())
        dwb.close()
        check("Automatic audit backup ZIP created", bool(getattr(ctx, "backup_path", "")) and os.path.isfile(ctx.backup_path))
        with zipfile.ZipFile(ctx.backup_path, "r") as bz:
            bnames = bz.namelist()
            check("Audit backup ZIP contains snapshot & workbooks", "audit_snapshot.json" in bnames and len(bnames) >= 3)
        opt_dir = os.path.join(tmp, "opt_test")
        os.makedirs(opt_dir, exist_ok=True)
        bk_op = Book()
        ws_op = bk_op.sheet("RULES")
        for ci, hn in enumerate(h_pa, 1):
            ws_op.put(2, ci, hn)
        op_rows = [
            {"Change Type": "Added", "Name": "Broad_Allow", "Source": "10.10.0.0/16", "Destination": "10.20.0.0/16", "Service": "443", "Action": "Allow", "Enable": "Enabled"},
            {"Change Type": "Added", "Name": "Shadowed_Allow", "Source": "10.10.1.5", "Destination": "10.20.1.5", "Service": "443", "Action": "Allow", "Enable": "Enabled"},
            {"Change Type": "Added", "Name": "Merge_A", "Source": "10.30.1.1", "Destination": "10.40.1.1", "Service": "80", "Action": "Allow", "Enable": "Enabled"},
            {"Change Type": "Added", "Name": "Merge_B", "Source": "10.30.1.1", "Destination": "10.40.1.1", "Service": "443", "Action": "Allow", "Enable": "Enabled"},
            {"Change Type": "Added", "Name": "Disabled_Old", "Source": "10.50.1.1", "Destination": "10.60.1.1", "Service": "22", "Action": "Allow", "Enable": "Disabled"},
        ]
        for ri, rv in enumerate(op_rows, 3):
            full_rv = dict.fromkeys(h_pa, "")
            full_rv.update(rv)
            for ci, hn in enumerate(h_pa, 1):
                ws_op.put(ri, ci, full_rv[hn])
        bk_op.save(os.path.join(opt_dir, "172_16_188_15_vsys1_-_Policy.xlsx"))
        ores = scan_rule_optimization([opt_dir], ctx.cfg)
        check("Rule Optimiser detects shadowed, mergeable & disabled",
              any(x["shadowed_name"] == "Shadowed_Allow" for x in ores["shadowed"])
              and any("Merge Services" in x["merge_type"] for x in ores["mergeable"])
              and any(x["rule_name"] == "Disabled_Old" for x in ores["cleanup"]))
        opt_xlsx = os.path.join(tmp, "out", "Opt_Test.xlsx")
        export_optimization_xlsx(ores, opt_xlsx)
        owb = XlsxBook(opt_xlsx)
        check("Rule Optimiser workbook has 4 sheets", "Shadowed & Duplicate" in owb.names() and "Mergeable Rules" in owb.names())
        owb.close()
        prev_diff = compare_with_previous_run(ctx2, os.path.join(tmp, "out"))
        check("compare_with_previous_run compares against backup ZIP", bool(prev_diff["prev_file"]))
        auth_p = os.path.join(tmp, "auth_test.json")
        add_or_update_user("GANESH", "Secret@123", "Admin", path=auth_p)
        add_or_update_user("viewer1", "View@123", "Viewer", path=auth_p)
        save_auth_enabled(True, path=auth_p)
        set_idle_minutes(20, path=auth_p)
        a_loaded = load_auth(auth_p)
        check("Auth 600k PBKDF2, roles & idle_minutes persisted",
              a_loaded["enabled"] and a_loaded["idle_minutes"] == 20
              and a_loaded["users"]["GANESH"]["iterations"] == 600000
              and get_user_role("viewer1", path=auth_p) == "Viewer"
              and verify_auth("GANESH", "Secret@123", path=auth_p)
              and not verify_auth("GANESH", "WrongPw", path=auth_p))
        check("get_user_role fails closed to Viewer for unknown user", get_user_role("unknown_user", path=auth_p) == "Viewer")
        # Flow-based line_coverage: A->X + B->Y must NOT cover A,B -> X,Y
        ln_flow = RfcLine()
        ln_flow.sr, ln_flow.src, ln_flow.dst, ln_flow.ports = 1, parse_ip_text("10.1.1.1, 10.1.1.2"), parse_ip_text("10.2.2.1, 10.2.2.2"), PortSet([("tcp", 443, 443)])
        r_ax = Rule(); r_ax.src, r_ax.dst, r_ax.ports, r_ax.enabled = parse_ip_text("10.1.1.1"), parse_ip_text("10.2.2.1"), PortSet([("tcp", 443, 443)]), True
        r_by = Rule(); r_by.src, r_by.dst, r_by.ports, r_by.enabled = parse_ip_text("10.1.1.2"), parse_ip_text("10.2.2.2"), PortSet([("tcp", 443, 443)]), True
        cov_flow = line_coverage("900000099", ln_flow, [r_ax, r_by])
        check("Flow-based line_coverage rejects cross-product false Covered", cov_flow.status == "Partially covered")
        # Multi-Rule Split across zones/firewalls covering 1 RFC line
        ln_sp = RfcLine()
        ln_sp.sr, ln_sp.src, ln_sp.dst, ln_sp.ports = 1, parse_ip_text("10.1.1.1, 10.1.1.2"), parse_ip_text("10.2.2.1"), PortSet([("tcp", 443, 443)])
        rs1 = Rule(); rs1.tab, rs1.name, rs1.src, rs1.dst, rs1.ports, rs1.enabled = "Zone_A", "R_Split_1", parse_ip_text("10.1.1.1"), parse_ip_text("10.2.2.1"), PortSet([("tcp", 443, 443)]), True
        rs2 = Rule(); rs2.tab, rs2.name, rs2.src, rs2.dst, rs2.ports, rs2.enabled = "Zone_B", "R_Split_2", parse_ip_text("10.1.1.2"), parse_ip_text("10.2.2.1"), PortSet([("tcp", 443, 443)]), True
        cov_sp = line_coverage("900000098", ln_sp, [rs1, rs2])
        check("Multi-Rule Split across zones covers single RFC line", cov_sp.status == "Covered" and getattr(cov_sp, "split_rules", False))
        # Multiple RFC lines combined into 1 firewall rule
        v_ml, _ = run_pir_test_case("RFC900000097-1", "Added", "Allow", "10.10.1.1", "10.20.1.1", "80, 443",
                                    [("900000097", 1, "10.10.1.1", "10.20.1.1", "tcp/80"), ("900000097", 2, "10.10.1.1", "10.20.1.1", "tcp/443")], ctx.cfg)
        check("Multiple RFC lines combined into single rule pass (NO) with note", v_ml.status == "NO" and any("Combined 2 RFC lines" in n for n in v_ml.notes))
        # Object names with embedded IPs/CIDRs
        ar_obj = parse_addr_cell("HOST-10.10.1.5\nNET_10_20_0_0_24")
        check("Object names HOST-IP & NET_10_20_0_0_24 extract IPs cleanly",
              not ar_obj.unresolved and ar_obj.ips.overlaps(parse_ip_text("10.10.1.5")) and ar_obj.ips.overlaps(parse_ip_text("10.20.0.0/24")))
        # Custom named services: tcp_8080_8090, Custom-9443, SVC_8443, oracle-1521
        sv_c = parse_services(["tcp_8080_8090", "Custom-9443", "SVC_8443", "oracle-1521"])
        check("Custom named services (tcp_8080_8090, Custom-9443, SVC_8443, oracle-1521) resolve to ports",
              not sv_c.unresolved and sv_c.ports.contains(8085, "tcp") and sv_c.ports.contains(9443, "tcp") and sv_c.ports.contains(8443, "tcp") and sv_c.ports.contains(1521, "tcp"))
        # Auto edited_scope: older IP on EDITED rule + newly added (+) IP matching RFC -> NO
        v_ed_auto, _ = run_pir_test_case("RFC900000096-1", "Edited", "Allow", "10.99.9.9\n+ 10.50.1.5", "10.20.1.1", "443",
                                         [("900000096", 1, "10.50.1.5", "10.20.1.1", "tcp/443")], ctx.cfg)
        check("Auto edited_scope passes EDITED rule when +added IP matches RFC", v_ed_auto.status == "NO")
        ar_neg1 = parse_addr_cell("!10.10.1.0/24")
        ar_neg2 = parse_addr_cell("10.10.1.0/24 (Negated)")
        check("Negated IP (! and (Negated)) detected cleanly", ar_neg1.negated and ar_neg2.negated)
        v_neg, r_neg = run_pir_test_case("RFC900000095-1", "Added", "Allow", "!10.10.1.0/24", "10.20.1.1", "443",
                                         [("900000095", 1, "10.10.1.0/24", "10.20.1.1", "tcp/443")], ctx.cfg)
        check("Negated rule flags YES with Negated PIR Root Cause", v_neg.status == "YES" and classify_pir_cause(v_neg, r_neg) == "Negated Source / Destination (!)")
        # Completeness gate: bad checksum blocks PASS
        gate_ctx = AuditContext(ctx.cfg)
        gate_ctx.sheets = {"900000001": ctx.sheets["900000001"]}
        v_ok = Verdict(); v_ok.status = "NO"
        gate_ctx.verdicts = {0: v_ok}
        bad_rep = AlgoSecReport("bad.xlsx"); bad_rep.checksum_ok = False
        gate_ctx.reports = [bad_rep]
        gate_ctx.coverage_summary = (1, 1, [])
        check("Completeness gate blocks PASS on checksum mismatch", overall_status(gate_ctx) == "INCOMPLETE")
        # XlsxBook rejects DOCTYPE XML
        xxe_zip = os.path.join(tmp, "xxe.xlsx")
        with zipfile.ZipFile(xxe_zip, "w") as xz:
            xz.writestr("xl/workbook.xml", '<!DOCTYPE foo><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>')
            xz.writestr("xl/_rels/workbook.xml.rels", '<Relationships/>')
        xxe_blocked = False
        try:
            XlsxBook(xxe_zip)
        except AuditError:
            xxe_blocked = True
        check("XlsxBook rejects DOCTYPE XML declarations", xxe_blocked)
        rq_res = check_rfc_quality(ctx.sheets, ctx.cfg)
        check("RFC Quality Pre-Check runs on sheets", rq_res["total_sheets"] >= 1 and "counts" in rq_res)
        any_causes = [ctx.verdicts[r.uid].pir_cause for r in ctx.rules if ctx.verdicts[r.uid].status == "YES"]
        check("PIR Root Cause auto-tagged on deviations", bool(any_causes) and all(c and c != "No Issue" for c in any_causes))
        trend_html = os.path.join(tmp, "out", "Trend_Test.html")
        export_executive_trend_html(ctx, trend_html)
        check("Executive Trend HTML report generated", os.path.isfile(trend_html) and os.path.getsize(trend_html) > 500)
        db_p = os.path.join(tmp, "out", "test_hist.db")
        save_audit_sqlite(ctx, db_p)
        sq_rows = query_sqlite_history(db_p, "RFC900000001")
        check("SQLite audit history saves & queries rules", os.path.isfile(db_p) and len(sq_rows) >= 1)
        pdf_p = os.path.join(tmp, "out", "SignOff_Test.pdf")
        export_management_pdf(ctx, pdf_p)
        with open(pdf_p, "rb") as pf:
            pdf_b = pf.read()
        check("Printable PDF Sign-Off report generated", pdf_b.startswith(b"%PDF-1.4") and b"%%EOF" in pdf_b)
        mat_rows = build_app_owner_matrix(ctx)
        check("Rule risk scoring & App/Owner matrix populated", any(ctx.verdicts[r.uid].risk_score > 0 for r in ctx.rules) and len(mat_rows) >= 1)
        record_system_event("selftest_user", "Admin", "Auth", "LOGIN_SIGN_IN", "SUCCESS", "Test login", db_path=db_p)
        record_system_event("selftest_user", "Admin", "Error", "RUN_AUDIT", "FAILED", "Test failure", db_path=db_p)
        sl_rows, sl_st = query_system_logs("Errors / Failed Only", db_path=db_p)
        check("System Logs tracks logins, features & errors", sl_st["total"] >= 2 and sl_st["logins"] >= 1 and sl_st["errors"] >= 1 and len(sl_rows) == 1)
        qa_ok, qa_sum, _qa_lines = run_qa_benchmark(ctx.cfg)
        check("Audit QA benchmark 100%% accuracy (%d/%d)" % (qa_sum["passed"], qa_sum["total"]), qa_ok and qa_sum["total"] >= 100 and qa_sum["accuracy_pct"] == 100.0)
        tm_wb = XlsxBook(outs[1])
        tm_names = tm_wb.names()
        tm_rows = tm_wb.rows("Traceability Matrix") if "Traceability Matrix" in tm_names else []
        tm_wb.close()
        check("RFC-to-Firewall Traceability Matrix sheet populated", "Traceability Matrix" in tm_names and len(tm_rows) >= 5)
        check("RFC Quality Check sheet in Audit workbook", "RFC Quality Check" in tm_names)
        if getattr(sys, "frozen", False):
            check("no network modules imported", True)
        else:
            with open(
                os.path.abspath(__file__), "r", encoding="utf-8", errors="replace"
            ) as f:
                src = f.read()
            pat = r"^\s*(?:import|from)\s+(%s)\b" % "|".join(
                NETWORK_MODULES
            )
            check(
                "no network modules imported", not re.search(pat, src, re.M)
            )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    lines.append(
        "SELFTEST %s (%d failed)"
        % ("FAILED" if fails else "PASSED", len(fails))
    )
    return not fails, lines


# === window (Tkinter, v2.0.0 executive sidebar console) ===
def run_gui():
    try:
        import tkinter as tk
        from tkinter import ttk, filedialog, messagebox
    except ImportError:
        print(
            "Tkinter is not available in this Python. Use the command"
            " line instead:\n python fwaudit.py run --algosec <folder>"
            " --rfc <folder> --out <folder>"
        )
        return 2
    import queue
    import threading
    if sys.platform == "win32":
        try:
            import ctypes
            try:
                ctypes.windll.shcore.SetProcessDpiAwareness(1)
            except Exception:
                ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

    state_path = os.path.join(tool_dir(), "fwaudit_gui.json")
    try:
        with open(state_path, "r", encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}

    root = tk.Tk()
    auth_cfg = load_auth()
    logged_in_user = {"name": ""}

    def _show_login_modal(locked=False):
        root.withdraw()
        lw = tk.Toplevel(root)
        lw.title("PolicyPulse — DXC Technology Sign In")
        sw, sh = lw.winfo_screenwidth(), lw.winfo_screenheight()
        lw.geometry("%dx%d+0+0" % (sw, sh))
        try:
            lw.state("zoomed")
        except Exception:
            pass
        lw.minsize(900, 620)
        lw.configure(bg="#FFFFFF")

        split = tk.Frame(lw, bg="#FFFFFF")
        split.pack(fill="both", expand=True)
        split.columnconfigure(0, weight=12)
        split.columnconfigure(1, weight=10)
        split.rowconfigure(0, weight=1)

        # Left Hero Panel (DXC Royal Blue with concentric arcs & orange pulse line)
        hero = tk.Canvas(split, bg="#0A3394", highlightthickness=0, bd=0)
        hero.grid(row=0, column=0, sticky="nsew")

        lgn_img = None
        try:
            lgn_img = tk.PhotoImage(data=DXC_LOGIN_LOGO_B64)
        except Exception:
            lgn_img = None

        def _draw_hero(ev=None):
            hero.delete("all")
            hw = max(hero.winfo_width(), 640)
            hh = max(hero.winfo_height(), 620)
            # Subtle concentric arc rings
            hero.create_oval(hw * 0.28, -hh * 0.25, hw * 1.15, hh * 0.62, outline="#1847B3", width=2)
            hero.create_oval(hw * 0.42, -hh * 0.12, hw * 1.02, hh * 0.48, outline="#1847B3", width=2)
            hero.create_oval(-hw * 0.28, hh * 0.55, hw * 0.48, hh * 1.32, outline="#1847B3", width=2)
            # Orange ECG heartbeat pulse near bottom
            py = hh - 74
            pts = [
                0, py, hw * 0.12, py, hw * 0.16, py - 12, hw * 0.20, py,
                hw * 0.27, py, hw * 0.30, py - 8, hw * 0.32, py + 10,
                hw * 0.35, py - 46, hw * 0.38, py + 26, hw * 0.41, py,
                hw * 0.52, py, hw * 0.56, py - 10, hw * 0.60, py, hw, py,
            ]
            hero.create_line(*pts, fill="#FF7A45", width=3, smooth=False)
            hero.create_oval(hw * 0.35 - 4, py - 46 - 4, hw * 0.35 + 4, py - 46 + 4, fill="#FFFFFF", outline="#FF7A45", width=2)
            # Brand text & bullets
            x0, y0 = 56, max(48, int(hh * 0.10))
            hero.create_text(x0, y0, text="DXC TECHNOLOGY  •  FIREWALL CHANGE AUDIT & GRC", anchor="w", fill="#93C5FD", font=("Segoe UI", 9, "bold"))
            t_pol = hero.create_text(x0, y0 + 40, text="Policy", anchor="w", fill="#FFFFFF", font=("Segoe UI", 32, "bold"))
            bb_pol = hero.bbox(t_pol)
            pulse_x = (bb_pol[2] + 4) if bb_pol else (x0 + 172)
            hero.create_text(pulse_x, y0 + 40, text="PULSE", anchor="w", fill="#FF7A45", font=("Segoe UI", 32, "bold"))
            hero.create_rectangle(x0, y0 + 72, x0 + 46, y0 + 76, fill="#FF7A45", outline="")
            hero.create_text(x0, y0 + 96, text="Firewall change audit, PIR verification & rulebase governance", anchor="w", fill="#DCEAFE", font=("Segoe UI", 11))
            if lgn_img is not None:
                hero.create_rectangle(x0, y0 + 124, x0 + 266, y0 + 194, fill="#FFFFFF", outline="")
                hero.create_image(x0 + 133, y0 + 159, image=lgn_img)
            by = y0 + 226
            for btitle, bsub in [
                ("Exact IPSet & PortSet RFC Verification", "Validates AlgoSec PA & CP changes against 9-digit RFC port sheets"),
                ("Compliance, SMAX Expiry & Chain of Custody", "Maps ISO 27001, PCI DSS, NIST 800-53 with SHA-256 evidence"),
                ("Bulk IP Decommission & Rule Optimiser", "Scans full rulebases for retiring IPs, shadowed & mergeable rules"),
            ]:
                hero.create_oval(x0, by + 4, x0 + 8, by + 12, fill="#FF7A45", outline="")
                hero.create_text(x0 + 18, by + 6, text=btitle, anchor="w", fill="#FFFFFF", font=("Segoe UI", 10, "bold"))
                hero.create_text(x0 + 18, by + 25, text=bsub, anchor="w", fill="#BFDBFE", font=("Segoe UI", 9))
                by += 54
            hero.create_text(x0, hh - 26, text="Version %s  •  DXC Technology • Built by Ganesh A  •  works offline, nothing leaves this computer" % VERSION, anchor="w", fill="#93C5FD", font=("Segoe UI", 8))

        hero.bind("<Configure>", _draw_hero)
        _draw_hero()

        # Right White Sign-In Panel
        rpanel = tk.Frame(split, bg="#FFFFFF")
        rpanel.grid(row=0, column=1, sticky="nsew")
        lf = tk.Frame(rpanel, bg="#FFFFFF", width=360)
        lf.place(relx=0.5, rely=0.5, anchor="center", width=360)

        tk.Label(lf, text="Screen locked" if locked else "Sign in", bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 20, "bold")).pack(anchor="w")
        tk.Label(
            lf,
            text="Sign in again to continue where you stopped." if locked else "Enter your PolicyPulse operator credentials.",
            bg="#FFFFFF", fg="#64748B", font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(2, 22))

        tk.Label(lf, text="User name", bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        u_var = tk.StringVar(value=logged_in_user["name"] or state.get("operator", ""))
        u_ent = ttk.Entry(lf, textvariable=u_var, font=("Segoe UI", 10))
        u_ent.pack(fill="x", pady=(4, 14), ipady=5)

        tk.Label(lf, text="Password", bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        p_var = tk.StringVar()
        p_ent = ttk.Entry(lf, textvariable=p_var, show="*", font=("Segoe UI", 10))
        p_ent.pack(fill="x", pady=(4, 6), ipady=5)

        err_var = tk.StringVar(value="")
        tk.Label(lf, textvariable=err_var, bg="#FFFFFF", fg="#DC2626", font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(2, 12))
        ok_login = {"ok": False}

        def try_login(*_):
            if verify_auth(u_var.get(), p_var.get()):
                ok_login["ok"] = True
                logged_in_user["name"] = u_var.get().strip()
                lw.destroy()
            else:
                err_var.set("Invalid username or password.")
                p_var.set("")
                p_ent.focus_set()

        tk.Button(
            lf, text="Sign in", command=try_login, bg="#E8601C", fg="#FFFFFF",
            activebackground="#C84E12", activeforeground="#FFFFFF",
            font=("Segoe UI", 10, "bold"), relief="flat", pady=9, cursor="hand2",
        ).pack(fill="x", pady=(2, 14))
        tk.Label(
            lf,
            text="Forgot the password? Ask an administrator to reset it in Settings (or delete fwaudit_auth.json next to the program).",
            bg="#FFFFFF", fg="#64748B", font=("Segoe UI", 8), wraplength=350, justify="left",
        ).pack(anchor="w", pady=(0, 12))
        tk.Button(
            lf, text="Quit", command=lw.destroy, bg="#FFFFFF", fg="#2563EB",
            activebackground="#F8FAFC", relief="flat", font=("Segoe UI", 9, "bold"), cursor="hand2",
        ).pack(anchor="center")

        p_ent.bind("<Return>", try_login)
        u_ent.bind("<Return>", lambda *_: p_ent.focus_set())
        (p_ent if u_var.get().strip() else u_ent).focus_set()
        root.wait_window(lw)
        if ok_login["ok"]:
            root.deiconify()
            return True
        return False

    if auth_cfg["enabled"]:
        if not _show_login_modal(locked=False):
            root.destroy()
            return 0

    root.title("PolicyPulse — DXC Firewall Audit & Compliance Console v%s" % VERSION)
    # ---- Design system: one palette, one type scale, DPI-aware sizing ----
    UI = {
        "bg": "#F4F6FB", "card": "#FFFFFF", "border": "#E3E8F0", "border_strong": "#CBD5E1",
        "ink": "#0F172A", "text": "#1E293B", "muted": "#64748B", "faint": "#94A3B8",
        "primary": "#2563EB", "primary_hover": "#1D4ED8", "primary_soft": "#EFF4FF",
        "accent": "#FF7A45", "nav": "#0B1220", "nav_active": "#1A2540",
        "ok": "#15803D", "ok_soft": "#EAF7EF", "bad": "#B91C1C", "bad_soft": "#FDECEC",
        "warn": "#B45309", "warn_soft": "#FFF6E0", "na_soft": "#F1F5F9", "select": "#DBEAFE",
    }
    try:
        _ui_scale = max(1.0, float(root.winfo_fpixels("1i")) / 96.0)
    except Exception:
        _ui_scale = 1.0

    def _px(n):
        return int(round(n * _ui_scale))

    # Treeview column widths in this file are written for 96 dpi; scale them
    # so headers and cells are not clipped at 125% / 150% Windows scaling.
    _orig_tv_column = ttk.Treeview.column

    def _tv_column(self, column, option=None, **kw):
        for _k in ("width", "minwidth"):
            if isinstance(kw.get(_k), int):
                kw[_k] = _px(kw[_k])
        return _orig_tv_column(self, column, option, **kw)

    ttk.Treeview.column = _tv_column

    root.geometry("%dx%d" % (_px(1320), _px(840)))
    root.minsize(_px(1080), _px(680))
    if sys.platform == "win32" and state.get("window_zoomed", True):
        try:
            root.state("zoomed")
        except Exception:
            pass
    root.configure(bg=UI["bg"])
    root.option_add("*Font", "{Segoe UI} 9")
    root.option_add("*TCombobox*Listbox.font", "{Segoe UI} 9")
    root.option_add("*TCombobox*Listbox.selectBackground", UI["select"])
    root.option_add("*TCombobox*Listbox.selectForeground", UI["ink"])

    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")
    style.configure(".", focuscolor=UI["primary"])
    style.configure("TFrame", background=UI["bg"])
    style.configure("Card.TFrame", background=UI["card"])
    style.configure("TLabel", background=UI["bg"], foreground=UI["ink"], font=("Segoe UI", 9))
    style.configure("Card.TLabel", background=UI["card"], foreground=UI["ink"], font=("Segoe UI", 9))
    style.configure("TCheckbutton", background=UI["card"], foreground=UI["ink"], font=("Segoe UI", 9))
    style.configure("TRadiobutton", background=UI["card"], foreground=UI["ink"], font=("Segoe UI", 9))
    _field = dict(fieldbackground=UI["card"], background=UI["card"], foreground=UI["ink"],
                  bordercolor=UI["border_strong"], lightcolor=UI["card"], darkcolor=UI["card"],
                  insertcolor=UI["ink"], padding=[8, 5], relief="flat")
    style.configure("TEntry", **_field)
    style.map("TEntry", bordercolor=[("focus", UI["primary"])], lightcolor=[("focus", UI["primary"])])
    style.configure("TCombobox", arrowcolor=UI["muted"], **_field)
    style.map("TCombobox",
              bordercolor=[("focus", UI["primary"])], lightcolor=[("focus", UI["primary"])],
              fieldbackground=[("readonly", UI["card"])], foreground=[("readonly", UI["ink"])],
              selectbackground=[("readonly", UI["card"])], selectforeground=[("readonly", UI["ink"])],
              background=[("active", UI["na_soft"])])
    style.configure("TSpinbox", arrowcolor=UI["muted"], **_field)
    # Secondary (default) button: white, hairline border
    style.configure("TButton", background="#EEF2F7", foreground=UI["text"],
                    bordercolor="#D5DCE6", lightcolor="#EEF2F7", darkcolor="#EEF2F7",
                    font=("Segoe UI", 9, "bold"), padding=[12, 6], relief="solid", borderwidth=1)
    style.map("TButton",
              background=[("disabled", UI["bg"]), ("pressed", "#D5DCE6"), ("active", "#E2E8F0")],
              lightcolor=[("active", "#E2E8F0")], darkcolor=[("active", "#E2E8F0")],
              bordercolor=[("focus", UI["primary"]), ("active", UI["faint"])],
              foreground=[("disabled", UI["faint"])])
    # Primary button
    style.configure("DXC.TButton", background=UI["primary"], foreground="#FFFFFF",
                    bordercolor=UI["primary"], lightcolor=UI["primary"], darkcolor=UI["primary"],
                    font=("Segoe UI", 9, "bold"), padding=[16, 6], relief="flat", borderwidth=1)
    style.map("DXC.TButton",
              background=[("disabled", "#BFD0F5"), ("pressed", "#1E40AF"), ("active", UI["primary_hover"])],
              bordercolor=[("disabled", "#BFD0F5"), ("active", UI["primary_hover"])],
              lightcolor=[("active", UI["primary_hover"])], darkcolor=[("active", UI["primary_hover"])],
              foreground=[("disabled", "#FFFFFF")])
    # Strong / dark button (jump-to actions)
    style.configure("Sec.TButton", background=UI["ink"], foreground="#FFFFFF",
                    bordercolor=UI["ink"], lightcolor=UI["ink"], darkcolor=UI["ink"],
                    font=("Segoe UI", 9, "bold"), padding=[12, 6], relief="flat", borderwidth=1)
    style.map("Sec.TButton", background=[("disabled", UI["border_strong"]), ("active", "#334155")],
              bordercolor=[("active", "#334155")], foreground=[("disabled", "#FFFFFF")])
    # Soft-tinted secondary (was referenced but never styled)
    style.configure("DXCSecondary.TButton", background=UI["primary_soft"], foreground=UI["primary_hover"],
                    bordercolor="#C7D7FB", lightcolor=UI["primary_soft"], darkcolor=UI["primary_soft"],
                    font=("Segoe UI", 9, "bold"), padding=[12, 6], relief="flat", borderwidth=1)
    style.map("DXCSecondary.TButton", background=[("disabled", UI["bg"]), ("active", "#DCE7FE")],
              foreground=[("disabled", UI["faint"])])
    style.configure("Treeview", background=UI["card"], fieldbackground=UI["card"], foreground=UI["text"],
                    rowheight=_px(26), font=("Segoe UI", 9), borderwidth=0, relief="flat")
    style.map("Treeview", background=[("selected", UI["select"])], foreground=[("selected", UI["ink"])])
    style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
    style.configure("Treeview.Heading", background="#F8FAFC", foreground="#475569",
                    font=("Segoe UI", 9, "bold"), padding=[8, 6], relief="flat", borderwidth=0,
                    bordercolor=UI["border"], lightcolor="#F8FAFC", darkcolor=UI["border"])
    style.map("Treeview.Heading", background=[("active", "#EEF2F7")], foreground=[("active", UI["ink"])])
    for _orient in ("Vertical", "Horizontal"):
        style.configure("%s.TScrollbar" % _orient, background="#CBD5E1", troughcolor=UI["bg"],
                        bordercolor=UI["bg"], lightcolor="#CBD5E1", darkcolor="#CBD5E1",
                        arrowcolor=UI["muted"], gripcount=0, relief="flat", borderwidth=0)
        style.map("%s.TScrollbar" % _orient, background=[("active", "#94A3B8")])
    style.configure("TProgressbar", background=UI["primary"], troughcolor="#E2E8F0",
                    bordercolor="#E2E8F0", lightcolor=UI["primary"], darkcolor=UI["primary"])
    style.configure("TNotebook", background=UI["bg"], borderwidth=0)
    style.configure("TNotebook.Tab", background=UI["bg"], foreground=UI["muted"], padding=[14, 6],
                    font=("Segoe UI", 9, "bold"), borderwidth=0)
    style.map("TNotebook.Tab", background=[("selected", UI["card"])], foreground=[("selected", UI["primary"])])

    # --- State variables ---
    var = dict(
        (k, tk.StringVar(value=state.get(k, "")))
        for k in ("algosec", "rfc", "out", "smax", "operator")
    )
    if not var["out"].get():
        var["out"].set(os.path.join(tool_dir(), "output"))
    if logged_in_user["name"]:
        var["operator"].set(logged_in_user["name"])
    elif not var["operator"].get():
        var["operator"].set(default_operator())
    date_var = tk.StringVar(value="")

    # --- Root Layout: Left Navy Sidebar + Right Content Area ---
    shell = tk.Frame(root, bg="#F4F6FB")
    shell.pack(fill="both", expand=True)

    try:
        import tkinter.font as _tkf
        _sb_w = max(236, _tkf.Font(family="Segoe UI", size=15, weight="bold").measure("PolicyPULSE") + 44)
    except Exception:
        _sb_w = 236
    sidebar = tk.Frame(shell, bg="#0B1220", width=_sb_w)
    sidebar.pack(side="left", fill="y")
    sidebar.pack_propagate(False)

    right_col = tk.Frame(shell, bg="#F4F6FB")
    right_col.pack(side="left", fill="both", expand=True)

    # Sidebar Brand Block (PolicyPULSE + DXC logo)
    sb_brand = tk.Frame(sidebar, bg="#0B1220", padx=14, pady=10)
    sb_brand.pack(fill="x")
    bp_row = tk.Frame(sb_brand, bg="#0B1220")
    bp_row.pack(fill="x", anchor="w")
    tk.Label(bp_row, text="Policy", bg="#0B1220", fg="#FFFFFF", font=("Segoe UI", 15, "bold")).pack(side="left")
    tk.Label(bp_row, text="PULSE", bg="#0B1220", fg="#FF7A45", font=("Segoe UI", 15, "bold")).pack(side="left", padx=(3, 0))
    sb_title_lbl = tk.Label(
        sb_brand, text="Firewall audit & governance", bg="#0B1220", fg="#93C5FD",
        font=("Segoe UI", 8), anchor="w", justify="left", wraplength=_sb_w - 28,
    )
    sb_title_lbl.pack(anchor="w", fill="x", pady=(2, 6))

    logo_loaded = None
    for lname in ("dxc_logo.png", "dxc_logo.gif"):
        lp = os.path.join(tool_dir(), lname)
        if os.path.isfile(lp):
            try:
                logo_loaded = tk.PhotoImage(file=lp)
                break
            except Exception:
                logo_loaded = None
    if logo_loaded is None:
        try:
            logo_loaded = tk.PhotoImage(data=DXC_LOGO_B64)
        except Exception:
            logo_loaded = None
    if logo_loaded is not None:
        logo_card = tk.Frame(sb_brand, bg="#FFFFFF", padx=6, pady=3)
        logo_card.pack(fill="x", pady=(2, 4))
        logo_lbl = tk.Label(logo_card, image=logo_loaded, bg="#FFFFFF")
        logo_lbl.image = logo_loaded
        logo_lbl.pack()

    # ---- Top bar: white, hairline border, stacked page title ----
    # Right-hand pills are packed BEFORE the title/search so Tk gives them
    # their space first and they can never be clipped by a long subtitle.
    hdr_bar = tk.Frame(right_col, bg=UI["card"], height=_px(58))
    hdr_bar.pack(fill="x")
    hdr_bar.pack_propagate(False)
    tk.Frame(right_col, bg=UI["border"], height=1).pack(fill="x")
    hdr_right = tk.Frame(hdr_bar, bg=UI["card"])
    hdr_right.pack(side="right", padx=(8, 14), fill="y")

    page_title_var = tk.StringVar(value="Overview")
    page_sub_var = tk.StringVar(value="Firewall compliance posture, trends & changes since last audit")
    hdr_left = tk.Frame(hdr_bar, bg=UI["card"])
    hdr_left.pack(side="left", padx=(18, 10), fill="y")
    tk.Label(hdr_left, textvariable=page_title_var, bg=UI["card"], fg=UI["ink"], font=("Segoe UI", 13, "bold"),
             anchor="w").pack(anchor="w", pady=(_px(7), 0))
    tk.Label(hdr_left, textvariable=page_sub_var, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8),
             anchor="w").pack(anchor="w")

    g_search_var = tk.StringVar()
    gs_frame = tk.Frame(hdr_bar, bg=UI["na_soft"], padx=8, pady=3, highlightthickness=1,
                        highlightbackground=UI["border"], highlightcolor=UI["primary"])
    gs_frame.pack(side="left", padx=(12, 8), pady=_px(12))
    tk.Label(gs_frame, text="🔍", bg=UI["na_soft"], fg=UI["muted"], font=("Segoe UI", 9)).pack(side="left", padx=(0, 4))
    gs_ent = tk.Entry(
        gs_frame, textvariable=g_search_var, width=30, bg=UI["na_soft"], fg=UI["ink"],
        insertbackground=UI["ink"], relief="flat", font=("Segoe UI", 9)
    )
    gs_ent.pack(side="left")
    gs_kbd = tk.Label(gs_frame, text="Ctrl K", bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 7, "bold"),
                      padx=5, highlightthickness=1, highlightbackground=UI["border"], cursor="hand2")
    gs_kbd.pack(side="left", padx=(6, 0))
    _gs_hint = "Search rules, IPs, RFCs…"

    def _gs_placeholder(on):
        if on and not g_search_var.get():
            gs_ent.configure(fg=UI["faint"])
            g_search_var.set(_gs_hint)
        elif not on and g_search_var.get() == _gs_hint:
            g_search_var.set("")
            gs_ent.configure(fg=UI["ink"])

    gs_ent.bind("<FocusIn>", lambda _e: (_gs_placeholder(False), gs_frame.configure(highlightbackground=UI["primary"])))
    gs_ent.bind("<FocusOut>", lambda _e: (_gs_placeholder(True), gs_frame.configure(highlightbackground=UI["border"])))
    _gs_placeholder(True)

    def _run_global_search(_ev=None):
        q_txt = g_search_var.get().strip()
        if q_txt == _gs_hint:
            q_txt = ""
        if last_ctx_holder.get("ctx") is None:
            return
        flt_status.set("All")
        flt_field.set("All Fields")
        flt_search.set(q_txt)
        populate_results()
        select_page("results")

    gs_ent.bind("<Return>", _run_global_search)

    def _pill(parent, text, bg, fg):
        return tk.Label(parent, text=text, bg=bg, fg=fg, font=("Segoe UI", 8, "bold"), padx=10, pady=3)

    offline_pill = _pill(hdr_right, "● OFFLINE", UI["ok_soft"], UI["ok"])
    offline_pill.pack(side="right", padx=(4, 0), pady=_px(15))
    status_pill = _pill(hdr_right, "READY", UI["primary_soft"], UI["primary_hover"])
    status_pill.pack(side="right", padx=4, pady=_px(15))

    def lock_session_ui():
        if not load_auth()["enabled"]:
            messagebox.showinfo("Login Not Enabled", "Enable Username & Password Login in Settings to use Lock / sign out.")
            return
        if not _show_login_modal(locked=True):
            root.destroy()
            return
        if logged_in_user["name"]:
            var["operator"].set(logged_in_user["name"])

    soc_dark = {"on": False}
    def _ghost_btn(parent, text, cmd=None):
        b = tk.Button(parent, text=text, command=cmd, bg=UI["card"], fg=UI["text"], activebackground=UI["na_soft"],
                      activeforeground=UI["ink"], relief="flat", bd=0, font=("Segoe UI", 8, "bold"),
                      padx=10, pady=4, cursor="hand2", highlightthickness=1, highlightbackground=UI["border"])
        b.bind("<Enter>", lambda _e: b.configure(bg=UI["na_soft"]))
        b.bind("<Leave>", lambda _e: b.configure(bg=UI["card"]))
        return b

    theme_btn = tk.Button(
        hdr_right, text="🌙 Dark SOC",
        bg=UI["ink"], fg="#F8FAFC", activebackground="#334155", activeforeground="#FFFFFF",
        relief="flat", bd=0, font=("Segoe UI", 8, "bold"), padx=10, pady=4, cursor="hand2"
    )
    theme_btn.pack(side="right", padx=4, pady=_px(15))

    _ghost_btn(hdr_right, "🔒 Lock", lock_session_ui).pack(side="right", padx=4, pady=_px(15))

    def _fmt_op_badge():
        u = var["operator"].get().strip() or "Operator"
        if load_auth()["enabled"]:
            return "%s (%s)" % (u, get_user_role(u))
        return u

    op_badge_var = tk.StringVar(value=_fmt_op_badge())
    var["operator"].trace_add("write", lambda *_: op_badge_var.set(_fmt_op_badge()))
    op_wrap = tk.Frame(hdr_right, bg=UI["card"])
    op_wrap.pack(side="right", padx=(4, 8))
    op_avatar = tk.Label(op_wrap, text="?", bg=UI["primary"], fg="#FFFFFF", font=("Segoe UI", 9, "bold"),
                         width=2, pady=1)
    op_avatar.pack(side="left", pady=_px(15))
    tk.Label(op_wrap, textvariable=op_badge_var, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 9, "bold"),
             padx=6).pack(side="left")

    def _sync_avatar(*_):
        n = (var["operator"].get().strip() or "?")
        op_avatar.configure(text=n[:1].upper())

    var["operator"].trace_add("write", _sync_avatar)
    _sync_avatar()

    # ---- Status bar (bottom) ----
    sbar = tk.Frame(right_col, bg=UI["card"], height=_px(26))
    sbar.pack(side="bottom", fill="x")
    sbar.pack_propagate(False)
    tk.Frame(sbar, bg=UI["border"], height=1).pack(side="top", fill="x")
    sb_state_var = tk.StringVar(value="● Ready")
    sb_state_lbl = tk.Label(sbar, textvariable=sb_state_var, bg=UI["card"], fg=UI["ok"], font=("Segoe UI", 8, "bold"), padx=12)
    sb_state_lbl.pack(side="left")
    sb_run_var = tk.StringVar(value="No audit run in this session")
    tk.Label(sbar, textvariable=sb_run_var, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8)).pack(side="left", padx=(0, 12))
    tk.Label(sbar, text="v%s" % VERSION, bg=UI["card"], fg=UI["faint"], font=("Segoe UI", 8), padx=12).pack(side="right")
    sb_keys = tk.Label(sbar, text="Ctrl+K  commands   •   F1  shortcuts", bg=UI["card"], fg=UI["muted"],
                       font=("Segoe UI", 8, "bold"), padx=8, cursor="hand2")
    sb_keys.pack(side="right")
    sb_pol_var = tk.StringVar(value="")
    tk.Label(sbar, textvariable=sb_pol_var, bg=UI["card"], fg=UI["faint"], font=("Segoe UI", 8), padx=8).pack(side="right")

    def _refresh_policy_status():
        try:
            p_ = load_config()["policy"]
            sb_pol_var.set("Policy: merged=%s · multi-RFC=%s+%s · deny=%s · proto=%s" % (
                p_.get("merged_rule"), p_.get("multi_rfc"), p_.get("multi_rfc_fallback", "union"),
                p_.get("deny_deviation", "review"), p_.get("assumed_protocol", "review")))
        except Exception:
            sb_pol_var.set("")

    _refresh_policy_status()

    def set_busy(text=None):
        if text:
            sb_state_var.set("◌ " + text)
            sb_state_lbl.configure(fg=UI["primary"])
        else:
            sb_state_var.set("● Ready")
            sb_state_lbl.configure(fg=UI["ok"])

    # ---- Toast notifications (non-blocking, bottom-right, stackable) ----
    _toasts = []

    def toast(title, msg="", kind="info", action=None, ms=5200):
        acc = {"ok": UI["ok"], "bad": UI["bad"], "warn": UI["warn"]}.get(kind, UI["primary"])
        icon = {"ok": "✓", "bad": "✗", "warn": "!"}.get(kind, "i")
        t = tk.Toplevel(root)
        t.overrideredirect(True)
        try:
            t.attributes("-topmost", True)
            t.attributes("-alpha", 0.98)
        except Exception:
            pass
        t.configure(bg=UI["border_strong"])
        inner = tk.Frame(t, bg=UI["card"], padx=14, pady=10)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        tk.Frame(inner, bg=acc, width=4).pack(side="left", fill="y", padx=(0, 10))
        tk.Label(inner, text=icon, bg=acc, fg="#FFFFFF", font=("Segoe UI", 9, "bold"), width=2).pack(side="left", anchor="n")
        txt = tk.Frame(inner, bg=UI["card"], padx=10)
        txt.pack(side="left", fill="both", expand=True)
        tk.Label(txt, text=title, bg=UI["card"], fg=UI["ink"], font=("Segoe UI", 10, "bold"), anchor="w").pack(anchor="w")
        if msg:
            tk.Label(txt, text=msg, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8), anchor="w",
                     justify="left", wraplength=_px(300)).pack(anchor="w", pady=(2, 0))
        if action:
            a_lbl, a_cmd = action
            al = tk.Label(txt, text=a_lbl + "  →", bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 9, "bold"),
                          cursor="hand2")
            al.pack(anchor="w", pady=(6, 0))
            al.bind("<Button-1>", lambda _e: (_close(), a_cmd()))
        xb = tk.Label(inner, text="✕", bg=UI["card"], fg=UI["faint"], cursor="hand2", font=("Segoe UI", 9))
        xb.pack(side="right", anchor="n")

        def _close():
            if t in _toasts:
                _toasts.remove(t)
            try:
                t.destroy()
            except Exception:
                pass
            _relayout()

        def _relayout():
            y_off = 0
            for tw in reversed(_toasts):
                try:
                    tw.update_idletasks()
                    w_, h_ = tw.winfo_reqwidth(), tw.winfo_reqheight()
                    x_ = root.winfo_rootx() + root.winfo_width() - w_ - _px(22)
                    y_ = root.winfo_rooty() + root.winfo_height() - h_ - _px(40) - y_off
                    tw.geometry("+%d+%d" % (x_, y_))
                    y_off += h_ + _px(10)
                except Exception:
                    pass

        xb.bind("<Button-1>", lambda _e: _close())
        _toasts.append(t)
        _relayout()
        root.after(ms, _close)
        return t

    # ---- Operating mode: MOCK (offline development, simulated AlgoSec - default) or REAL (Bank AlgoSec) ----
    _init_mode = str(((load_config().get("algosec") or {}).get("mode")) or CONFIG["algosec"].get("mode") or "mock").lower()
    run_mode = {"mode": "real" if _init_mode == "real" else "mock", "modules": [], "real_core": None}
    SIM_TAG = "[SIMULATED ALGOSEC DATA - OFFLINE DEVELOPMENT MODE]"

    _prov_tls = threading.local()   # per-thread data-provenance label for the export being written

    class _ProvCore(object):
        """Core seen by the companion modules: identical, except that report titles carry the data provenance.
        Default: SIMULATED in offline development mode, nothing extra in real mode. An export of imported or
        mixed data sets a label for its own thread only (see _provenance), so no shared state is swapped and
        modules working in other threads are not affected."""

        def __init__(self, real, simulated):
            self.__dict__["_real"] = real
            self.__dict__["SIMULATED"] = bool(simulated)

        def __getattr__(self, name):
            return getattr(self.__dict__["_real"], name)

        @property
        def PROVENANCE(self):
            lab_ = getattr(_prov_tls, "label", None)
            return lab_ or ("SIMULATED ALGOSEC DATA - OFFLINE DEVELOPMENT MODE (not real Bank firewall data)" if self.SIMULATED else None)

        def title_block(self, ws, title, lines=()):
            lab_ = getattr(_prov_tls, "label", None)
            tag_ = ("[%s]" % lab_) if lab_ else (SIM_TAG if self.SIMULATED else "")
            return self.__dict__["_real"].title_block(ws, ("%s  %s" % (tag_, title)) if tag_ else title, lines)

    def _SimCore(real):
        return _ProvCore(real, True)

    class _provenance(object):
        """with _provenance('IMPORTED DATA'): ... -> exports written in this thread carry that label."""

        def __init__(self, label):
            self.label, self.prev = label, None

        def __enter__(self):
            self.prev = getattr(_prov_tls, "label", None)
            _prov_tls.label = self.label or None
            return self

        def __exit__(self, *_):
            _prov_tls.label = self.prev

    def _ui_error_text(msg, limit=600):
        """Text shown in error dialogs: no HTML tags, no proxy/HTTP headers, no stack traces, no session values;
        cut at a clean boundary. The full technical detail stays in the log file only."""
        t = str(msg or "")
        t = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", t, flags=re.I | re.S)
        t = re.sub(r"<br\s*/?>|</p>|</h\d>|</div>|</pre>", "\n", t, flags=re.I)
        t = re.sub(r"<[^>]{0,400}>", " ", t)
        keep, stack = [], False
        for ln in t.splitlines():
            if re.match(r"^\s*(via|x-[\w-]+|set-cookie|cookie|server|proxy-[\w-]+|forwarded|authorization)\s*:", ln, re.I):
                continue
            if re.match(r"^\s*(traceback \(most recent call last\)|file \".+\", line \d+|at [\w$.<>]+\(.*\)|caused by:)", ln, re.I) or (
                    stack and (ln.startswith((" ", "\t")) or not ln.strip())):
                stack = True
                continue
            stack = False
            keep.append(ln.rstrip())
        t = "\n".join(x for x in keep if x.strip())
        t = redact_event_text(t)
        t = re.sub(r"[ \t]{2,}", " ", t).strip()
        if len(t) > limit:
            t = t[:limit].rsplit(" ", 1)[0].rstrip(" ,;:-") + " …"
        return t or "An error occurred (details in the log file)."

    class _RedactLogFilter(logging.Filter):
        """Diagnostic log redaction: no credentials, session values or tokens reach fwaudit.log."""

        def filter(self, record):
            try:
                msg_ = record.getMessage()
                if record.exc_info and not record.exc_text:
                    record.exc_text = logging.Formatter().formatException(record.exc_info)
                if record.exc_text:
                    record.exc_text = redact_event_text(record.exc_text)
                record.msg, record.args = redact_event_text(msg_), None
            except Exception:
                pass
            return True

    _fw_logger = logging.getLogger("fwaudit")
    if not any(isinstance(f_, _RedactLogFilter) for f_ in _fw_logger.filters):
        _fw_logger.addFilter(_RedactLogFilter())

    def _core_for_modules(real_core):
        run_mode["real_core"] = real_core
        return _ProvCore(real_core, run_mode["mode"] == "mock")

    def _register_module(mod_, core_):
        mod_.set_core(_core_for_modules(core_))
        if mod_ not in run_mode["modules"]:
            run_mode["modules"].append(mod_)

    mode_bar = tk.Label(right_col, text="⚠  OFFLINE DEVELOPMENT MODE  •  SIMULATED ALGOSEC DATA  •  results are NOT real Bank "
                                        "firewall or AlgoSec data — for development and testing only",
                        bg="#B45309", fg="#FFFFFF", font=("Segoe UI", 9, "bold"), anchor="w", padx=14, pady=4)
    if run_mode["mode"] == "mock":
        mode_bar.pack(fill="x")

    workspace = tk.Frame(right_col, bg="#F4F6FB", padx=12, pady=10)
    workspace.pack(fill="both", expand=True)
    workspace.rowconfigure(0, weight=1)
    workspace.columnconfigure(0, weight=1)

    pages = {}
    # Grouping only - every page keeps its key, so existing shortcuts/code are unchanged.
    nav_sections = [
        ("DASHBOARDS", [
            ("overview", "Overview", "📊", "Where firewall compliance stands after the latest audit"),
            ("intel", "Firewall Intelligence", "🧭", "Environment-wide view from stored AlgoSec snapshots & analyses — click any card to drill down"),
            ("comp", "Compliance", "🛡", "ISO 27001, PCI DSS & NIST 800-53 control scorecard"),
        ]),
        ("ALGOSEC", [
            ("algosec", "AlgoSec Live", "🛰", "Read-only AlgoSec API: sync rulebases, daily review, optimisation & IP search"),
            ("gsearch", "Global Firewall Search", "🔎", "Find rules by IP, subnet, port, protocol, rule, RFC — across all firewalls"),
            ("adv", "Advanced Analysis", "🧪", "Risk, duplicate, shadowed, ANY, disabled & unused rules, unused objects, policy change history"),
            ("traffic", "Traffic Flow Analyzer", "🚦", "AlgoSec Traffic Simulation Query: allowed / blocked, path, rules, zones, NAT"),
        ]),
        ("OPTIMIZATION", [
            ("aopt", "AlgoSec Optimization", "📈", "Per-firewall optimisation from AlgoSec: unused, shadowed, redundant, consolidation, risky"),
            ("tight", "Policy Tuner", "✂", "Intelligence Policy Tuner — AlgoSec Rule Tightening: unused source / destination IPs and ports, original vs proposed rule"),
            ("xfw", "Cross-Firewall Intel", "🔀", "Same policy across firewalls, DC vs DR differences, different ports, missing rules"),
            ("opt", "Rule Optimiser", "⚡", "Detect shadowed, duplicate, mergeable & unused rules"),
        ]),
        ("OPERATIONS", [
            ("rfcintel", "RFC Intelligence", "📑", "Verify RFC port sheets against the current policy and change reports — post-implementation review"),
            ("onaudit", "Online Run Audit", "🌐", "Run Audit on changes pulled live from AlgoSec — same PIR engine; the offline Run Audit tab is unchanged"),
            ("ondecom", "Online IP Decommission", "🧯", "Every firewall rule that configures the IPs you are decommissioning — synchronized AlgoSec policy data, read-only"),
            ("auto", "Automation Center", "⏱", "Scheduled analyses, automatic reports, alerts, review reminders and trends"),
        ]),
        ("AUDIT", [
            ("dash", "Run Audit", "▶", "Select AlgoSec, RFC & SMAX sources and run audit"),
            ("results", "Audit Results", "🔍", "Filter, inspect, override false positives & export rules"),
            ("jobs", "Audit History", "🕒", "Previous runs, SHA-256 chain of custody & ZIP backups"),
            ("master", "Consolidator", "📦", "Merge 30 / 60 / 90 days of Daily Consolidated sheets"),
            ("decom", "IP Decom", "🧹", "Scan all-firewall rulebases for retiring server IPs"),
        ]),
        ("SET UP", [
            ("logs", "System Logs", "📋", "Logins, feature usage, errors & failed actions"),
            ("cfg", "Settings", "⚙", "Policy controls, firewall patterns, login & self-test"),
        ]),
    ]
    nav_items = [item for _, items in nav_sections for item in items]
    page_meta = dict((k, (lbl, sub)) for k, lbl, _, sub in nav_items)
    for key, _, _, _ in nav_items:
        fr = tk.Frame(workspace, bg="#F4F6FB")
        fr.grid(row=0, column=0, sticky="nsew")
        pages[key] = fr

    nav_btns = {}
    nav_bars = {}
    nav_counts = {}

    active_page = {"key": None}

    def _nav_hover(k, on):
        if k == active_page["key"]:
            return
        c = "#121B2E" if on else UI["nav"]
        nav_btns[k].configure(bg=c)
        nav_bars[k].configure(bg=c)
        nav_counts[k].configure(bg=c)

    def select_page(key):
        active_page["key"] = key
        if key == "logs":
            refresh_system_logs()
        pages[key].tkraise()
        lbl, sub = page_meta.get(key, (key, ""))
        page_title_var.set(lbl)
        page_sub_var.set(sub)
        for k, btn in nav_btns.items():
            if k == key:
                btn.configure(bg="#1A2540", fg="#FFFFFF")
                nav_bars[k].configure(bg="#FF7A45")
                nav_counts[k].configure(bg="#1A2540", fg="#FF7A45")
            else:
                btn.configure(bg="#0B1220", fg="#DCEAFE")
                nav_bars[k].configure(bg="#0B1220")
                nav_counts[k].configure(bg="#0B1220", fg="#93C5FD")

    # footer first (pinned to the bottom), then a scrollable nav area, so any
    # number of pages fits at any display scaling
    sb_foot = tk.Frame(sidebar, bg="#060B16", padx=14, pady=8)
    sb_foot.pack(side="bottom", fill="x")
    tk.Label(
        sb_foot, text="Version %s\nDXC Technology • Built by Ganesh A\nWorks fully offline" % VERSION,
        bg="#060B16", fg="#93C5FD", font=("Segoe UI", 7), anchor="w", justify="left", wraplength=_sb_w - 28,
    ).pack(anchor="w", fill="x")
    nav_wrap = tk.Frame(sidebar, bg="#0B1220")
    nav_wrap.pack(fill="both", expand=True)
    nav_cv = tk.Canvas(nav_wrap, bg="#0B1220", highlightthickness=0, bd=0)
    nav_sb = tk.Scrollbar(nav_wrap, orient="vertical", command=nav_cv.yview, width=6, bg="#0B1220",
                          troughcolor="#0B1220", activebackground="#334155", relief="flat", bd=0)
    nav_cv.configure(yscrollcommand=nav_sb.set)
    nav_cv.pack(side="left", fill="both", expand=True)
    nav_in = tk.Frame(nav_cv, bg="#0B1220")
    nav_win = nav_cv.create_window((0, 0), window=nav_in, anchor="nw")

    def _nav_layout(_e=None):
        nav_cv.configure(scrollregion=nav_cv.bbox("all"))
        nav_cv.itemconfigure(nav_win, width=nav_cv.winfo_width())
        need = nav_in.winfo_reqheight() > nav_cv.winfo_height() + 2
        if need and not nav_sb.winfo_ismapped():
            nav_sb.pack(side="right", fill="y")
        elif not need and nav_sb.winfo_ismapped():
            nav_sb.pack_forget()
            nav_cv.yview_moveto(0)

    nav_in.bind("<Configure>", _nav_layout)
    nav_cv.bind("<Configure>", _nav_layout)

    def _nav_wheel(e):
        if nav_in.winfo_reqheight() > nav_cv.winfo_height():
            nav_cv.yview_scroll(int(-e.delta / 120) or (-1 if e.delta > 0 else 1), "units")
        return "break"

    def _nav_bind_wheel(w):
        w.bind("<MouseWheel>", _nav_wheel, add="+")

    _nav_bind_wheel(nav_cv)
    _nav_bind_wheel(nav_in)

    for sec_title, items in nav_sections:
        _sl = tk.Label(
            nav_in, text=sec_title, bg="#0B1220", fg="#5B6B88",
            font=("Segoe UI", 7, "bold"), anchor="w", padx=14, pady=3
        )
        _sl.pack(fill="x", pady=(4, 0))
        _nav_bind_wheel(_sl)
        for key, label, icon, _sub in items:
            row_f = tk.Frame(nav_in, bg="#0B1220")
            row_f.pack(fill="x")
            bar = tk.Frame(row_f, bg="#0B1220", width=4)
            bar.pack(side="left", fill="y")
            btn = tk.Button(
                row_f, text=" %s  %s" % (icon, label), anchor="w",
                bg="#0B1220", fg="#DCEAFE", activebackground="#1A2540", activeforeground="#FFFFFF",
                relief="flat", bd=0, font=("Segoe UI", 9, "bold"), padx=8, pady=4, cursor="hand2",
                command=lambda k=key: select_page(k),
            )
            btn.pack(side="left", fill="x", expand=True)
            cnt_v = tk.StringVar(value="")
            cnt_l = tk.Label(row_f, textvariable=cnt_v, bg="#0B1220", fg="#93C5FD", font=("Segoe UI", 8, "bold"), padx=8)
            cnt_l.pack(side="right", fill="y")
            nav_btns[key] = btn
            nav_bars[key] = bar
            nav_counts[key] = cnt_l
            nav_counts[key + "_var"] = cnt_v
            for _w in (btn, cnt_l):
                _w.bind("<Enter>", lambda _e, k=key: _nav_hover(k, True))
                _w.bind("<Leave>", lambda _e, k=key: _nav_hover(k, False))
            cnt_l.bind("<Button-1>", lambda _e, k=key: select_page(k))
            for _w in (row_f, bar, btn, cnt_l):
                _nav_bind_wheel(_w)

    def make_card(parent, title=None, compact=False):
        outer = tk.Frame(parent, bg="#FFFFFF", bd=0, relief="flat", highlightbackground="#E3E8F0", highlightthickness=1)
        if title:
            hdr_c = tk.Frame(outer, bg="#FFFFFF", height=34)
            hdr_c.pack(fill="x")
            tk.Label(
                hdr_c, text=title, bg="#FFFFFF", fg="#0F172A", font=("Segoe UI", 10, "bold"), padx=12, pady=7
            ).pack(side="left")
            tk.Frame(outer, bg="#E2E8F0", height=1).pack(fill="x")
        pad_xy = (8, 5) if compact else (12, 10)
        inner = tk.Frame(outer, bg="#FFFFFF", padx=pad_xy[0], pady=pad_xy[1])
        inner.pack(fill="both", expand=True)
        return outer, inner

    def make_sortable(tree, cols):
        sort_state = {"col": None, "rev": False}

        def _sort_key(val):
            s = str(val or "").strip()
            if s.isdigit():
                return (0, int(s), "")
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%d-%b-%Y", "%d-%m-%Y", "%Y-%m-%d"):
                try:
                    return (1, datetime.datetime.strptime(s.split(" [")[0], fmt).timestamp(), "")
                except ValueError:
                    continue
            return (2, 0, s.lower())

        def sort_by(col):
            rev = (not sort_state["rev"]) if sort_state["col"] == col else False
            sort_state["col"], sort_state["rev"] = col, rev
            items = [(tree.set(iid, col), iid) for iid in tree.get_children("")]
            items.sort(key=lambda x: _sort_key(x[0]), reverse=rev)
            for idx, (_, iid) in enumerate(items):
                tree.move(iid, "", idx)
            for c in cols:
                arrow = (" ▼" if rev else " ▲") if c == col else ""
                tree.heading(c, text=c + arrow, command=lambda c=c: sort_by(c))

        for c in cols:
            tree.heading(c, text=c, command=lambda c=c: sort_by(c))

    # =========================================================================
    # PAGE 0: EXECUTIVE OVERVIEW DASHBOARD (CURRENT + HISTORICAL TRENDS)
    # =========================================================================
    p_ov = pages["overview"]
    p_ov.columnconfigure(0, weight=1)

    ov_meta_var = tk.StringVar(value="Click any KPI tile, chart bar, or deviation row to drill straight into the matching rules.")

    def _jump_to_results(status="All", search="", field="All Fields"):
        flt_status.set(status)
        flt_field.set(field)
        flt_search.set(search)
        populate_results()
        select_page("results")
    tk.Label(p_ov, textvariable=ov_meta_var, bg="#F4F6FB", fg="#475569", font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(0, 6))

    ov_kpi_grid = tk.Frame(p_ov, bg="#F4F6FB")
    ov_kpi_grid.pack(fill="x", pady=(0, 8))
    ov_kpis = {}
    ov_defs = [
        ("total", "Total Rules", "rules in audit", "#2563EB"),
        ("no", "Compliant (NO)", "matches RFC sheet", "#16A34A"),
        ("yes", "PIR Deviations (YES)", "mismatches found", "#DC2626"),
        ("review", "Pending Review", "missing sheet / name", "#D97706"),
        ("removed", "Total Removed Rules", "deleted / removed", "#64748B"),
        ("risky", "High-Risk Rules", "risky port or ANY", "#FF7A45"),
        ("expired", "Expired Temp", "SMAX temp expired", "#B91C1C"),
        ("missing_rfc", "Missing RFCs", "sheets needed", "#9333EA"),
        ("resolved", "Resolved vs Last", "YES/REV -> NO", "#059669"),
        ("regressed", "New / Regressed", "new or NO -> YES", "#E11D48"),
        ("coverage", "Firewall Coverage", "expected tabs", "#0284C7"),
        ("edited", "Edited Rules", "modified with +/-", "#2563EB"),
    ]
    for idx, (ok_k, ok_t, ok_sub, ok_c) in enumerate(ov_defs):
        r_i, c_i = divmod(idx, 6)
        ov_kpi_grid.columnconfigure(c_i, weight=1)
        card = tk.Frame(ov_kpi_grid, bg="#FFFFFF", highlightbackground="#D5E2F4", highlightthickness=1)
        card.grid(row=r_i, column=c_i, sticky="ew", padx=(0 if c_i == 0 else 4, 0 if c_i == 5 else 4), pady=(0 if r_i == 0 else 4, 0))
        tk.Frame(card, bg=ok_c, height=3).pack(fill="x")
        cb = tk.Frame(card, bg="#FFFFFF", padx=10, pady=6)
        cb.pack(fill="both", expand=True)
        vv = tk.StringVar(value="—")
        ov_kpis[ok_k] = vv
        l1 = tk.Label(cb, textvariable=vv, bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 18, "bold"))
        l1.pack(anchor="w")
        l2 = tk.Label(cb, text=ok_t, bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 8, "bold"))
        l2.pack(anchor="w")
        l3 = tk.Label(cb, text=ok_sub, bg="#FFFFFF", fg="#64748B", font=("Segoe UI", 7))
        l3.pack(anchor="w")
        _kpi_action = {
            "total": lambda _e: _jump_to_results("All"),
            "yes": lambda _e: _jump_to_results("YES"),
            "no": lambda _e: _jump_to_results("NO"),
            "review": lambda _e: _jump_to_results("REVIEW"),
            "risky": lambda _e: _jump_to_results("Risky Only"),
            "expired": lambda _e: _jump_to_results("Expired Only"),
            "missing_rfc": lambda _e: _jump_to_results("REVIEW", "No RFC"),
            "resolved": lambda _e: _jump_to_results("NO"),
            "regressed": lambda _e: _jump_to_results("YES"),
            "coverage": lambda _e: select_page("dash"),
            "removed": lambda _e: _jump_to_results("Removed"),
            "edited": lambda _e: _jump_to_results("Edited"),
        }.get(ok_k, lambda _e: _jump_to_results("All"))
        for _kw in (card, cb, l1, l2, l3):
            _kw.configure(cursor="hand2")
            _kw.bind("<Button-1>", _kpi_action)

    # Audit Health Score Bar (/1000) inspired by SOC Scorecards
    ov_score_card = tk.Frame(p_ov, bg="#FFFFFF", highlightbackground="#D5E2F4", highlightthickness=1)
    ov_score_card.pack(fill="x", pady=(0, 8))
    ov_sc_in = tk.Frame(ov_score_card, bg="#FFFFFF", padx=12, pady=8)
    ov_sc_in.pack(fill="x")
    ov_score_var = tk.StringVar(value="— / 1000")
    ov_score_lbl_var = tk.StringVar(value="Run an audit to calculate Audit Health Score")
    sc_left = tk.Frame(ov_sc_in, bg="#FFFFFF")
    sc_left.pack(side="left", fill="x", expand=True)
    sc_top = tk.Frame(sc_left, bg="#FFFFFF")
    sc_top.pack(fill="x")
    tk.Label(sc_top, text="Audit Health Score", bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 9, "bold")).pack(side="left")
    tk.Label(sc_top, textvariable=ov_score_var, bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 12, "bold")).pack(side="left", padx=(12, 8))
    tk.Label(sc_top, textvariable=ov_score_lbl_var, bg="#FFFFFF", fg="#16A34A", font=("Segoe UI", 8, "bold")).pack(side="left")
    cv_score = tk.Canvas(sc_left, bg="#FFFFFF", height=12, highlightthickness=0)
    cv_score.pack(fill="x", pady=(4, 0))
    def export_trend_html_ui():
        c = last_ctx_holder.get("ctx")
        if c is None:
            messagebox.showinfo("No Audit Loaded", "Run an audit first to export the Executive Trend HTML report.")
            return
        out_dir = last_outputs.get("folder") or var["out"].get().strip() or os.getcwd()
        hp = os.path.join(out_dir, "PolicyPulse_Executive_Trend_%s.html" % datetime.date.today().strftime("%Y%m%d"))
        export_executive_trend_html(c, hp)
        _open_path(hp)

    ttk.Button(
        ov_sc_in, text="Review Deviations →", style="DXC.TButton",
        command=lambda: _jump_to_results("YES"),
    ).pack(side="right", padx=(6, 0))
    def export_pdf_ui():
        c = last_ctx_holder.get("ctx")
        if c is None:
            messagebox.showinfo("No Audit Loaded", "Run an audit first to export the PDF Sign-Off Report.")
            return
        out_dir = last_outputs.get("folder") or var["out"].get().strip() or os.getcwd()
        pp = os.path.join(out_dir, "PolicyPulse_SignOff_%s.pdf" % datetime.date.today().strftime("%Y%m%d"))
        export_management_pdf(c, pp)
        _open_path(pp)

    def show_app_matrix_ui():
        c = last_ctx_holder.get("ctx")
        if c is None:
            messagebox.showinfo("No Audit Loaded", "Run an audit first to view the App & Owner Matrix.")
            return
        mw = tk.Toplevel(root)
        mw.title("Application & Owner Risk Matrix")
        mw.geometry("860x480")
        sf = tk.Frame(mw, bg="#FFFFFF", padx=10, pady=8)
        sf.pack(fill="x")
        tk.Label(sf, text="Search App / Owner / Firewall:", bg="#FFFFFF", font=("Segoe UI", 9, "bold")).pack(side="left")
        q_v = tk.StringVar()
        ttk.Entry(sf, textvariable=q_v, width=32).pack(side="left", padx=8)
        mcols = ("Application", "Asset Owner", "Firewall", "Rules", "Max Risk", "YES", "Expired")
        mtree = ttk.Treeview(mw, columns=mcols, show="headings")
        for mc, mw_c in zip(mcols, (180, 170, 110, 65, 80, 65, 70)):
            mtree.column(mc, width=mw_c, anchor="center" if mw_c < 90 else "w")
            mtree.heading(mc, text=mc)
        mtree.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        mat = build_app_owner_matrix(c)

        def _ref_m(*_):
            for iid in mtree.get_children():
                mtree.delete(iid)
            ql = q_v.get().strip().lower()
            for r_m in mat:
                if ql and ql not in (r_m["app"] + " " + r_m["owner"] + " " + r_m["tab"]).lower():
                    continue
                mtree.insert("", "end", values=(r_m["app"], r_m["owner"], r_m["tab"], r_m["rules"], r_m["max_risk"], r_m["yes"], r_m["expired"]))

        q_v.trace_add("write", _ref_m)
        _ref_m()

    ttk.Button(
        ov_sc_in, text="📄 Export PDF Summary", style="DXCSecondary.TButton",
        command=export_pdf_ui,
    ).pack(side="right", padx=(6, 0))
    ttk.Button(
        ov_sc_in, text="App & Owner Matrix", style="DXCSecondary.TButton",
        command=show_app_matrix_ui,
    ).pack(side="right", padx=(6, 0))
    ttk.Button(
        ov_sc_in, text="📊 Executive Trend HTML", style="DXCSecondary.TButton",
        command=export_trend_html_ui,
    ).pack(side="right", padx=(12, 0))

    # Charts Row 1: Firewall Breakdown (Stacked) + Risky Ports + Firewall Coverage Donut
    ov_row1 = tk.Frame(p_ov, bg="#F4F6FB")
    ov_row1.pack(fill="both", expand=True, pady=(0, 8))
    ov_row1.columnconfigure(0, weight=5)
    ov_row1.columnconfigure(1, weight=4)
    ov_row1.columnconfigure(2, weight=3)
    ov_row1.rowconfigure(0, weight=1)

    c_fw_card, c_fw_in = make_card(ov_row1, "Rules by Firewall Tab (NO / YES / REVIEW)", compact=True)
    c_fw_card.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
    cv_fw = tk.Canvas(c_fw_in, bg="#FFFFFF", height=180, highlightthickness=0)
    cv_fw.pack(fill="both", expand=True)

    c_rk_card, c_rk_in = make_card(ov_row1, "Top Risky Ports & Broad CIDRs", compact=True)
    c_rk_card.grid(row=0, column=1, sticky="nsew", padx=5)
    cv_rk = tk.Canvas(c_rk_in, bg="#FFFFFF", height=180, highlightthickness=0)
    cv_rk.pack(fill="both", expand=True)

    c_dn_card, c_dn_in = make_card(ov_row1, "Firewall Coverage", compact=True)
    c_dn_card.grid(row=0, column=2, sticky="nsew", padx=(5, 0))
    cv_dn = tk.Canvas(c_dn_in, bg="#FFFFFF", height=180, highlightthickness=0)
    cv_dn.pack(fill="both", expand=True)

    # Row 2: Compliance Trend Across Runs + What Changed vs Previous Run
    ov_row2 = tk.Frame(p_ov, bg="#F4F6FB")
    ov_row2.pack(fill="both", expand=True)
    ov_row2.columnconfigure(0, weight=4)
    ov_row2.columnconfigure(1, weight=3)
    ov_row2.columnconfigure(2, weight=4)
    ov_row2.rowconfigure(0, weight=1)

    c_tr_card, c_tr_in = make_card(ov_row2, "Compliance % & Deviation Trend Across Runs", compact=True)
    c_tr_card.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
    cv_tr = tk.Canvas(c_tr_in, bg="#FFFFFF", height=160, highlightthickness=0)
    cv_tr.pack(fill="both", expand=True)

    c_ch_card, c_ch_in = make_card(ov_row2, "What Changed vs Previous Audit Backup", compact=True)
    c_ch_card.grid(row=0, column=1, sticky="nsew", padx=(5, 0))
    ch_cols = ("Tab", "Rule Name", "Was", "Now")
    ch_tree = ttk.Treeview(c_ch_in, columns=ch_cols, show="headings", height=6)
    for cc, cw in zip(ch_cols, (90, 175, 75, 75)):
        ch_tree.column(cc, width=cw, anchor="center" if cc in ("Was", "Now") else "w")
        ch_tree.heading(cc, text=cc)
    ch_y = ttk.Scrollbar(c_ch_in, orient="vertical", command=ch_tree.yview)
    ch_tree.configure(yscrollcommand=ch_y.set)
    ch_y.pack(side="right", fill="y")
    ch_tree.pack(side="left", fill="both", expand=True)

    c_inc_card, c_inc_in = make_card(ov_row2, "Recent PIR Deviations & Root Causes", compact=True)
    c_inc_card.grid(row=0, column=2, sticky="nsew", padx=(5, 0))
    inc_cols = ("Firewall", "Rule Name", "Verdict", "Root Cause")
    inc_tree = ttk.Treeview(c_inc_in, columns=inc_cols, show="headings", height=6)
    for ic_c, ic_w in zip(inc_cols, (78, 130, 58, 135)):
        inc_tree.column(ic_c, width=ic_w, anchor="center" if ic_c == "Verdict" else "w")
        inc_tree.heading(ic_c, text=ic_c)
    inc_y = ttk.Scrollbar(c_inc_in, orient="vertical", command=inc_tree.yview)
    inc_tree.configure(yscrollcommand=inc_y.set)
    inc_y.pack(side="right", fill="y")
    inc_tree.pack(side="left", fill="both", expand=True)
    def _open_tree_rule(tree_w):
        sel = tree_w.selection()
        if not sel:
            return
        vals = tree_w.item(sel[0], "values")
        if vals and len(vals) > 1 and vals[1]:
            _jump_to_results("All", str(vals[1]), "Rule Name")

    ch_tree.bind("<Double-1>", lambda _e: _open_tree_rule(ch_tree))
    inc_tree.bind("<Double-1>", lambda _e: _open_tree_rule(inc_tree))

    def _toggle_soc_theme():
        soc_dark["on"] = not soc_dark["on"]
        dk = soc_dark["on"]
        bg_p = "#060B16" if dk else "#F4F6FB"
        bg_c = "#0B1220" if dk else "#FFFFFF"
        theme_btn.configure(text="☀ Light Mode" if dk else "🌙 Dark SOC", bg="#334155" if dk else "#0F172A")
        for f_w in (p_ov, ov_kpi_grid, ov_row1, ov_row2):
            f_w.configure(bg=bg_p)
        for c_w in (ov_score_card, ov_sc_in, sc_left, sc_top, c_fw_card, c_fw_in, c_rk_card, c_rk_in, c_dn_card, c_dn_in, c_tr_card, c_tr_in, c_ch_card, c_ch_in, c_inc_card, c_inc_in):
            c_w.configure(bg=bg_c)
        for cv_w in (cv_score, cv_fw, cv_rk, cv_dn, cv_tr):
            cv_w.configure(bg=bg_c)
        c = last_ctx_holder.get("ctx")
        if c is not None:
            _draw_overview_charts(c)

    theme_btn.configure(command=_toggle_soc_theme)

    def _draw_overview_charts(ctx):
        # 0. Audit Health Score (/1000)
        tot_sc = max(len(ctx.rules), 1)
        s_sc = collections.Counter(ctx.verdicts[r.uid].status for r in ctx.rules)
        rk_sc = sum(1 for r in ctx.rules if ctx.verdicts[r.uid].risky_rule)
        raw_sc = int(round(1000.0 * (s_sc["NO"] / float(tot_sc)) - 8.0 * rk_sc - 12.0 * s_sc["YES"]))
        score_val = max(0, min(1000, raw_sc))
        ov_score_var.set("%d / 1000" % score_val)
        sc_tier = "Strong" if score_val >= 800 else ("Moderate" if score_val >= 550 else "Needs Attention")
        sc_col = "#16A34A" if score_val >= 800 else ("#D97706" if score_val >= 550 else "#DC2626")
        ov_score_lbl_var.set("%s  (%d compliant, %d deviations, %d risky)" % (sc_tier, s_sc["NO"], s_sc["YES"], rk_sc))
        cv_score.delete("all")
        sw_bar = max(cv_score.winfo_width(), 320)
        cv_score.create_rectangle(0, 2, sw_bar, 10, fill="#E2E8F0", outline="")
        fill_w = max(4, int(sw_bar * (score_val / 1000.0)))
        cv_score.create_rectangle(0, 2, fill_w, 10, fill=sc_col, outline="")

        # 1. Stacked Horizontal Bar per Firewall Tab
        cv_fw.delete("all")
        w = max(cv_fw.winfo_width(), 340)
        by_fw = collections.OrderedDict()
        for r in ctx.rules:
            by_fw.setdefault(r.tab, []).append(r)
        items = [(k, v) for k, v in by_fw.items() if v][:8]
        if items:
            max_n = max(len(v) for _, v in items) or 1
            y = 10
            bar_x = 95
            bar_w = max(w - bar_x - 40, 80)
            for fname, frs in items:
                fs = collections.Counter(ctx.verdicts[x.uid].status for x in frs)
                ftag = "fw_lbl_%s" % fname
                cv_fw.create_text(6, y + 8, text=fname[:13], anchor="w", fill="#0B1220", font=("Segoe UI", 8, "bold"), tags=(ftag,))
                cv_fw.tag_bind(ftag, "<Button-1>", lambda _e, fn=fname: _jump_to_results("All", fn, "Tab"))
                cv_fw.tag_bind(ftag, "<Enter>", lambda _e: cv_fw.configure(cursor="hand2"))
                cv_fw.tag_bind(ftag, "<Leave>", lambda _e: cv_fw.configure(cursor=""))
                cx = bar_x
                for st_k, col in (("NO", "#16A34A"), ("YES", "#DC2626"), ("REVIEW", "#F59E0B"), ("N/A", "#94A3B8")):
                    cnt = fs[st_k]
                    if cnt:
                        sw = bar_w * (cnt / float(max_n))
                        stag = "fw_seg_%s_%s" % (fname, st_k)
                        cv_fw.create_rectangle(cx, y + 1, cx + sw, y + 15, fill=col, outline="", tags=(stag,))
                        if sw >= 18:
                            cv_fw.create_text(cx + sw / 2, y + 8, text=str(cnt), fill="#FFFFFF", font=("Segoe UI", 7, "bold"), tags=(stag,))
                        cv_fw.tag_bind(stag, "<Button-1>", lambda _e, fn=fname, sk=st_k: _jump_to_results(sk, fn, "Tab"))
                        cv_fw.tag_bind(stag, "<Enter>", lambda _e: cv_fw.configure(cursor="hand2"))
                        cv_fw.tag_bind(stag, "<Leave>", lambda _e: cv_fw.configure(cursor=""))
                        cx += sw
                cv_fw.create_text(cx + 5, y + 8, text=str(len(frs)), anchor="w", fill="#475569", font=("Segoe UI", 8))
                y += 20

        # 2. Risky Ports Bar Chart
        cv_rk.delete("all")
        rw = max(cv_rk.winfo_width(), 280)
        rh = max(cv_rk.winfo_height(), 160)
        rc = collections.Counter()
        for r in ctx.rules:
            for p in ctx.verdicts[r.uid].risky_ports:
                rc[p] += 1
        top_r = rc.most_common(7)
        if top_r:
            # ranked horizontal bars: label | bar | count (labels never truncate
            # to 10 chars, and a single category no longer fills the card)
            mx = max(v for _, v in top_r) or 1
            dk_mode = soc_dark["on"]
            lbl_col = "#CBD5E1" if dk_mode else "#334155"
            track = "#1E293B" if dk_mode else "#EEF2F7"
            lab_w = _px(118)
            row_h = min(_px(30), (rh - 16) / float(len(top_r)))
            bar_h = max(_px(8), row_h * 0.42)
            bar_x0 = 14 + lab_w
            bar_x1 = rw - _px(44)
            for i, (lbl, cnt) in enumerate(top_r):
                cy = 10 + row_h * i + row_h / 2
                col = "#DC2626" if "ANY" in lbl else ("#FF7A45" if "LARGE" in lbl else "#2563EB")
                rtag = "rk_%d" % i
                nice = ("port " + lbl) if lbl.isdigit() else lbl.replace(":", " ")
                cv_rk.create_text(14, cy, text=nice, anchor="w", fill=lbl_col, font=("Segoe UI", 8, "bold"), tags=(rtag,))
                cv_rk.create_rectangle(bar_x0, cy - bar_h / 2, bar_x1, cy + bar_h / 2, fill=track, outline="", tags=(rtag,))
                bx1 = bar_x0 + max(4, (bar_x1 - bar_x0) * (cnt / float(mx)))
                cv_rk.create_rectangle(bar_x0, cy - bar_h / 2, bx1, cy + bar_h / 2, fill=col, outline="", tags=(rtag,))
                cv_rk.create_text(bar_x1 + 8, cy, text=str(cnt), anchor="w", fill=lbl_col, font=("Segoe UI", 9, "bold"), tags=(rtag,))
                cv_rk.tag_bind(rtag, "<Button-1>", lambda _e, lb=lbl: _jump_to_results("Risky Only", lb, "Risky"))
                cv_rk.tag_bind(rtag, "<Enter>", lambda _e: cv_rk.configure(cursor="hand2"))
                cv_rk.tag_bind(rtag, "<Leave>", lambda _e: cv_rk.configure(cursor=""))
        else:
            cv_rk.create_text(rw / 2, rh / 2, text="No risky ports flagged", fill="#64748B", font=("Segoe UI", 9))

        # 3. Firewall Coverage Donut
        cv_dn.delete("all")
        dw = max(cv_dn.winfo_width(), 200)
        dh = max(cv_dn.winfo_height(), 160)
        rec_n, exp_n, _ = ctx.coverage_summary
        pct = int(round(100.0 * rec_n / exp_n)) if exp_n else 0
        cx, cy, rad = dw / 2.0, dh / 2.0 - 6, min(dw, dh) * 0.34
        cv_dn.create_oval(cx - rad, cy - rad, cx + rad, cy + rad, fill="#E2E8F0", outline="")
        if pct >= 100:
            cv_dn.create_oval(cx - rad, cy - rad, cx + rad, cy + rad, fill="#16A34A", outline="")
        elif pct > 0:
            cv_dn.create_arc(cx - rad, cy - rad, cx + rad, cy + rad, start=90, extent=-3.6 * pct, fill="#16A34A", outline="")
        ir = rad * 0.62
        cv_dn.create_oval(cx - ir, cy - ir, cx + ir, cy + ir, fill="#FFFFFF", outline="")
        cv_dn.create_text(cx, cy - 6, text="%d/%d" % (rec_n, exp_n), fill="#0B1220", font=("Segoe UI", 13, "bold"))
        cv_dn.create_text(cx, cy + 12, text="%d%%" % pct, fill="#16A34A", font=("Segoe UI", 8, "bold"))
        cv_dn.configure(cursor="hand2")
        cv_dn.bind("<Button-1>", lambda _e: select_page("dash"))

        # 4. Multi-Run Compliance Trend Line Chart
        cv_tr.delete("all")
        tw = max(cv_tr.winfo_width(), 340)
        th = max(cv_tr.winfo_height(), 150)
        jobs = list(reversed(load_job_log()[:8]))
        if jobs:
            pts_ok, pts_yes = [], []
            n_j = len(jobs)
            x0, x1 = 34, tw - 20
            y_top, y_bot = 18, th - 26
            for i, jb in enumerate(jobs):
                tot_r = max(jb.get("rules", 1), 1)
                ok_pct = 100.0 * jb.get("pir_no", 0) / tot_r
                yes_pct = 100.0 * jb.get("pir_yes", 0) / tot_r
                px = x0 if n_j == 1 else x0 + (x1 - x0) * (i / float(n_j - 1))
                py_ok = y_bot - (y_bot - y_top) * (ok_pct / 100.0)
                py_yes = y_bot - (y_bot - y_top) * (yes_pct / 100.0)
                pts_ok.append((px, py_ok, jb.get("report_date", "")[:5], int(round(ok_pct)), jb))
                pts_yes.append((px, py_yes))
            cv_tr.create_line(x0, y_bot, x1, y_bot, fill="#CBD5E1")
            if len(pts_ok) > 1:
                poly_ok = [pts_ok[0][0], y_bot] + [c for p in pts_ok for c in p[:2]] + [pts_ok[-1][0], y_bot]
                cv_tr.create_polygon(*poly_ok, fill="#DCFCE7", outline="")
                poly_yes = [pts_yes[0][0], y_bot] + [c for p in pts_yes for c in p] + [pts_yes[-1][0], y_bot]
                cv_tr.create_polygon(*poly_yes, fill="#FEE2E2", outline="")
                cv_tr.create_line(*[c for p in pts_ok for c in p[:2]], fill="#16A34A", width=2.5)
                cv_tr.create_line(*[c for p in pts_yes for c in p], fill="#DC2626", width=2)
                d_yes = (100.0 * jobs[-1].get("pir_yes", 0) / max(jobs[-1].get("rules", 1), 1)) - (100.0 * jobs[-2].get("pir_yes", 0) / max(jobs[-2].get("rules", 1), 1))
                d_col = "#16A34A" if d_yes <= 0 else "#DC2626"
                d_txt = "Deviations %+.1f%% vs last run" % d_yes
                cv_tr.create_text(x1, 8, text=d_txt, anchor="e", fill=d_col, font=("Segoe UI", 7, "bold"))
            for idx_t, (px, py_ok, dlbl, opct, jb_item) in enumerate(pts_ok):
                ttag = "tr_pt_%d" % idx_t
                cv_tr.create_oval(px - 4, py_ok - 4, px + 4, py_ok + 4, fill="#16A34A", outline="#FFFFFF", width=1, tags=(ttag,))
                cv_tr.create_text(px, py_ok - 11, text="%d%%" % opct, fill="#16A34A", font=("Segoe UI", 7, "bold"), tags=(ttag,))
                cv_tr.create_text(px, th - 12, text=dlbl, fill="#64748B", font=("Segoe UI", 7), tags=(ttag,))
                cv_tr.tag_bind(ttag, "<Button-1>", lambda _e, j=jb_item: (refresh_jobs(), select_page("jobs"), ov_meta_var.set("Historical run: %s | %d rules | %d YES" % (j.get("timestamp", ""), j.get("rules", 0), j.get("pir_yes", 0)))))
                cv_tr.tag_bind(ttag, "<Enter>", lambda _e: cv_tr.configure(cursor="hand2"))
                cv_tr.tag_bind(ttag, "<Leave>", lambda _e: cv_tr.configure(cursor=""))
            cv_tr.create_text(x0 + 4, 8, text="Green = Compliant %  |  Red = Deviation %", anchor="w", fill="#475569", font=("Segoe UI", 7, "bold"))

    def _redraw_ov_if_ready(_ev=None):
        c = last_ctx_holder.get("ctx") if "last_ctx_holder" in locals() else None
        if c is not None:
            _draw_overview_charts(c)
        else:
            for _cv, _msg in (
                (cv_fw, "Run an audit to see firewall breakdown"),
                (cv_rk, "Run an audit to see risky port distribution"),
                (cv_dn, "Run an audit to see firewall coverage"),
                (cv_tr, "Run an audit to see multi-run trend"),
            ):
                _cv.delete("all")
                _w = max(_cv.winfo_width(), 220)
                _h = max(_cv.winfo_height(), 140)
                _cv.create_text(_w / 2.0, _h / 2.0, text=_msg, fill="#94A3B8", font=("Segoe UI", 9))

    for _ov_cv in (cv_fw, cv_rk, cv_dn, cv_tr):
        _ov_cv.bind("<Configure>", _redraw_ov_if_ready)

    # =========================================================================
    # PAGE 1: DASHBOARD & RUN
    # =========================================================================
    p_dash = pages["dash"]
    p_dash.columnconfigure(0, weight=1)

    # 1. KPI Strip
    kpi_strip = tk.Frame(p_dash, bg="#F4F6FB")
    kpi_strip.grid(row=0, column=0, sticky="ew", pady=(0, 10))
    kpi_vars = {}
    kpi_defs = [
        ("total", "TOTAL RULES", "#2563EB", "#EFF6FF"),
        ("yes", "PIR DEVIATIONS (YES)", "#DC2626", "#FEF2F2"),
        ("no", "COMPLIANT (NO)", "#16A34A", "#F0FDF4"),
        ("review", "PENDING REVIEW", "#D97706", "#FFFBEB"),
        ("risky", "HIGH-RISK RULES", "#FF7A45", "#FFF7ED"),
    ]
    for idx, (key, title, accent, tint) in enumerate(kpi_defs):
        kpi_strip.columnconfigure(idx, weight=1)
        card = tk.Frame(kpi_strip, bg="#FFFFFF", bd=0, highlightbackground="#D5E2F4", highlightthickness=1)
        card.grid(row=0, column=idx, sticky="ew", padx=(0 if idx == 0 else 5, 0 if idx == 4 else 5))
        tk.Frame(card, bg=accent, height=4).pack(fill="x")
        cbody = tk.Frame(card, bg=tint, padx=12, pady=8)
        cbody.pack(fill="both", expand=True)
        kpi_vars[key] = tk.StringVar(value="—")
        tk.Label(cbody, text=title, bg=tint, fg="#475569", font=("Segoe UI", 8, "bold")).pack(anchor="w")
        tk.Label(cbody, textvariable=kpi_vars[key], bg=tint, fg=accent, font=("Segoe UI", 20, "bold")).pack(anchor="w")

    # 2. Compliance Gauge + Missing RFC Card
    gauge_card, gauge_in = make_card(p_dash)
    gauge_card.grid(row=1, column=0, sticky="ew", pady=(0, 10))
    gauge_in.columnconfigure(0, weight=1)
    comp_lbl_var = tk.StringVar(value="Compliance Overview: Run an audit to inspect rule coverage & hygiene")
    _comp_lbl = tk.Label(gauge_in, textvariable=comp_lbl_var, bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 9, "bold"),
                         anchor="w", justify="left")
    _comp_lbl.grid(row=0, column=0, sticky="ew")
    # wrap instead of clipping the start of the line when the card is narrow
    _comp_lbl.bind("<Configure>", lambda e: _comp_lbl.configure(wraplength=max(200, e.width - 8)))
    missing_rfcs_holder = {"list": []}
    miss_row = tk.Frame(gauge_in, bg="#FFFFFF")
    miss_row.grid(row=0, column=1, sticky="e")
    miss_lbl_var = tk.StringVar(value="Missing RFC Sheets: —")
    tk.Label(miss_row, textvariable=miss_lbl_var, bg="#FFFFFF", fg="#B45309", font=("Segoe UI", 8, "bold")).pack(
        side="left", padx=(0, 8)
    )

    def copy_missing_rfcs():
        items = missing_rfcs_holder["list"]
        if not items:
            return
        txt = "\n".join("RFC" + n for n in items)
        root.clipboard_clear()
        root.clipboard_append(txt)
        messagebox.showinfo("Copied", "Copied %d missing RFC(s) to clipboard:\n%s" % (len(items), txt))

    def copy_smax_downloader():
        items = missing_rfcs_holder["list"]
        if not items:
            return
        cur_cfg = load_config()
        s_cfg = cur_cfg.get("smax", {})
        script = build_smax_browser_script(
            items,
            s_cfg.get("base_url") or CONFIG["smax"]["base_url"],
            s_cfg.get("tenant_id") or CONFIG["smax"]["tenant_id"],
        )
        root.clipboard_clear()
        root.clipboard_append(script)
        messagebox.showinfo(
            "SMAX Downloader Copied",
            "Copied SMAX batch downloader for %d missing RFC(s).\n\n"
            "How to use:\n"
            "1. Open your logged-in SMAX tab in Edge/Chrome.\n"
            "2. Press F12 -> Console, paste (Ctrl+V), and press Enter.\n"
            "3. Move the downloaded RFC_*.xlsx files into your RFC Port Sheets Folder and click Run Audit."
            % len(items),
        )

    smax_session_creds = {"user": "", "pw": ""}

    def fetch_missing_from_smax():
        items = missing_rfcs_holder["list"]
        if not items:
            return
        rfc_dir = var["rfc"].get().strip()
        if not rfc_dir:
            rfc_dir = filedialog.askdirectory(title="Select RFC Port Sheets Folder to Save Downloaded RFCs")
            if not rfc_dir:
                return
            var["rfc"].set(rfc_dir)
            refresh_badges()
        sp = os.path.join(tool_dir(), "smax_fetch.py")
        if not os.path.isfile(sp):
            messagebox.showerror(
                "smax_fetch.py Not Found",
                "Place smax_fetch.py in the same folder as fwaudit.py:\n%s" % tool_dir(),
            )
            return

        def _launch_fetch(u, p):
            smax_fetch_btn.configure(state="disabled")
            logbox.configure(state="normal")
            logbox.insert("end", "Fetching %d missing RFC(s) from SMAX into %s...\n" % (len(items), rfc_dir))
            logbox.see("end")
            logbox.configure(state="disabled")

            def _bg():
                import subprocess
                cur_cfg = load_config()
                cmd = smax_fetch_command(items, rfc_dir, cur_cfg, u, sp)
                try:
                    proc = subprocess.Popen(
                        cmd,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                    )
                    out_txt, _ = proc.communicate(input=p + "\n", timeout=300)
                    for ln in (out_txt or "").splitlines():
                        q.put(("log", ln))
                    q.put(("smax_done", (proc.returncode, rfc_dir)))
                except Exception as ex:
                    q.put(("log", "SMAX fetch error: %s" % ex))
                    q.put(("smax_done", (-1, rfc_dir)))

            threading.Thread(target=_bg, daemon=True).start()

        if smax_session_creds["user"] and smax_session_creds["pw"]:
            _launch_fetch(smax_session_creds["user"], smax_session_creds["pw"])
            return

        dlg = tk.Toplevel(root)
        dlg.title("SMAX Login — Fetch Missing RFCs")
        dlg.transient(root)
        dlg.grab_set()
        dlg.resizable(False, False)
        frm = tk.Frame(dlg, bg="#FFFFFF", padx=16, pady=14)
        frm.pack(fill="both", expand=True)
        tk.Label(frm, text="Download %d missing RFC(s) from SMAX" % len(items), bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 10, "bold")).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        tk.Label(frm, text="SMAX Username:", bg="#FFFFFF").grid(row=1, column=0, sticky="w", pady=3)
        v_su = tk.StringVar(value=smax_session_creds["user"])
        e_su = ttk.Entry(frm, textvariable=v_su, width=28)
        e_su.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=3)
        tk.Label(frm, text="SMAX Password:", bg="#FFFFFF").grid(row=2, column=0, sticky="w", pady=3)
        v_sp = tk.StringVar()
        e_sp = ttk.Entry(frm, textvariable=v_sp, show="*", width=28)
        e_sp.grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=3)
        v_rem = tk.BooleanVar(value=True)
        ttk.Checkbutton(frm, text="Keep in memory for this session only", variable=v_rem).grid(row=3, column=0, columnspan=2, sticky="w", pady=(6, 8))

        def _go(*_):
            u, p = v_su.get().strip(), v_sp.get()
            if not u or not p:
                messagebox.showwarning("Missing Credentials", "Enter both SMAX username and password.", parent=dlg)
                return
            if v_rem.get():
                smax_session_creds["user"], smax_session_creds["pw"] = u, p
            dlg.destroy()
            _launch_fetch(u, p)

        b_row = tk.Frame(frm, bg="#FFFFFF")
        b_row.grid(row=4, column=0, columnspan=2, sticky="e")
        ttk.Button(b_row, text="Cancel", command=dlg.destroy).pack(side="left", padx=(0, 6))
        ttk.Button(b_row, text="Download Missing RFCs", style="DXC.TButton", command=_go).pack(side="left")
        e_sp.bind("<Return>", _go)
        (e_sp if v_su.get() else e_su).focus_set()

    copy_miss_btn = ttk.Button(miss_row, text="Copy Missing RFCs", state="disabled", command=copy_missing_rfcs)
    copy_miss_btn.pack(side="left", padx=(0, 4))
    smax_dl_btn = ttk.Button(miss_row, text="Copy SMAX Downloader", state="disabled", command=copy_smax_downloader)
    smax_dl_btn.pack(side="left", padx=(0, 4))
    smax_fetch_btn = ttk.Button(miss_row, text="Fetch from SMAX", style="DXC.TButton", state="disabled", command=fetch_missing_from_smax)
    smax_fetch_btn.pack(side="left")

    comp_canvas = tk.Canvas(gauge_in, height=14, bg="#E2E8F0", highlightthickness=0)
    comp_canvas.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(6, 0))

    def draw_compliance_bar(yes_n=0, no_n=0, rev_n=0, na_n=0):
        comp_canvas.delete("all")
        tot_n = yes_n + no_n + rev_n + na_n
        if not tot_n:
            return
        w = max(comp_canvas.winfo_width(), 700)
        x = 0.0
        for cnt, col in ((no_n, "#16A34A"), (yes_n, "#DC2626"), (rev_n, "#F59E0B"), (na_n, "#94A3B8")):
            if cnt:
                seg_w = w * (cnt / float(tot_n))
                comp_canvas.create_rectangle(x, 0, x + seg_w, 14, fill=col, outline="")
                x += seg_w
        pct_ok = int(round(100.0 * no_n / tot_n))
        comp_lbl_var.set(
            "Compliance Overview: %d%% Approved (%d NO | %d YES Deviations | %d REVIEW | %d N/A)"
            % (pct_ok, no_n, yes_n, rev_n, na_n)
        )

    # 3. Audit Inputs & Actions Card
    inp_card, inp_in = make_card(p_dash, "Audit Workspace & Input Sources")
    inp_card.grid(row=2, column=0, sticky="ew", pady=(0, 10))
    inp_in.columnconfigure(1, weight=1)

    badges = {
        "algosec": tk.StringVar(value="Select folder"),
        "rfc": tk.StringVar(value="Optional (needed for PIR)"),
        "out": tk.StringVar(value="Output folder"),
        "smax": tk.StringVar(value="Optional"),
    }

    def refresh_badges(*_):
        ap = var["algosec"].get().strip()
        if ap and os.path.isdir(ap):
            n = len(discover_reports([ap]))
            badges["algosec"].set("● %d .xlsx file(s)" % n if n else "○ No .xlsx found")
        elif ap:
            badges["algosec"].set("✕ Folder not found")
        else:
            badges["algosec"].set("○ Select folder")

        rp = var["rfc"].get().strip()
        if rp and os.path.isdir(rp):
            n = sum(
                1 for f in os.listdir(rp)
                if _is_rfc_excel_file(os.path.join(rp, f))
            )
            badges["rfc"].set("● %d RFC file(s)" % n)
        elif rp:
            badges["rfc"].set("✕ Folder not found")
        else:
            badges["rfc"].set("○ Optional")

        sp = var["smax"].get().strip()
        if sp and os.path.exists(sp):
            badges["smax"].set("● " + os.path.basename(sp)[:20])
        elif sp:
            badges["smax"].set("✕ File not found")
        else:
            badges["smax"].set("○ Optional")

    for k in ("algosec", "rfc", "smax"):
        var[k].trace_add("write", refresh_badges)

    def pick_dir(k):
        d = filedialog.askdirectory(initialdir=var[k].get() or tool_dir())
        if d:
            var[k].set(d)

    def pick_file(k):
        f = filedialog.askopenfilename(filetypes=[("Excel or CSV", "*.xlsx *.xlsm *.csv")])
        if f:
            var[k].set(f)

    tk.Label(inp_in, text="Operator User ID (PREPARED BY)", bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 9, "bold")).grid(
        row=0, column=0, sticky="w", pady=3
    )
    op_row = tk.Frame(inp_in, bg="#FFFFFF")
    op_row.grid(row=0, column=1, columnspan=3, sticky="w", padx=8, pady=3)
    ttk.Entry(op_row, textvariable=var["operator"], width=26).pack(side="left")
    tk.Label(op_row, text="    Report Date (DD-MM-YYYY, optional):", bg="#FFFFFF", fg="#475569", font=("Segoe UI", 9)).pack(side="left")
    ttk.Entry(op_row, textvariable=date_var, width=14).pack(side="left", padx=6)

    for i, (label, k, fn) in enumerate(
        [
            ("AlgoSec Reports Folder", "algosec", pick_dir),
            ("RFC Port Sheets Folder", "rfc", pick_dir),
            ("Output Folder", "out", pick_dir),
            ("SMAX Export (optional)", "smax", pick_file),
        ],
        1,
    ):
        tk.Label(inp_in, text=label, bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 9)).grid(
            row=i, column=0, sticky="w", pady=3
        )
        ttk.Entry(inp_in, textvariable=var[k]).grid(row=i, column=1, sticky="ew", padx=8, pady=3)
        ttk.Button(inp_in, text="Browse", width=9, command=lambda k=k, fn=fn: fn(k)).grid(row=i, column=2, padx=4, pady=3)
        tk.Label(inp_in, textvariable=badges[k], width=22, bg="#FFFFFF", fg="#2563EB", font=("Segoe UI", 8, "bold"), anchor="w").grid(
            row=i, column=3, sticky="w", padx=6
        )

    btn_bar = tk.Frame(inp_in, bg="#FFFFFF")
    btn_bar.grid(row=5, column=0, columnspan=4, sticky="ew", pady=(10, 2))
    last_outputs = {"daily": None, "audit": None, "folder": None}
    last_ctx_holder = {"ctx": None}

    def _open_path(p):
        if p and os.path.exists(p) and hasattr(os, "startfile"):
            os.startfile(p)

    run_btn = ttk.Button(btn_bar, text="▶  Run Audit", style="DXC.TButton")
    run_btn.pack(side="left", padx=(0, 8))
    daily_btn = ttk.Button(
        btn_bar, text="Open Daily Report", state="disabled", command=lambda: _open_path(last_outputs["daily"])
    )
    daily_btn.pack(side="left", padx=3)
    audit_btn = ttk.Button(
        btn_bar, text="Open Audit Workbook", state="disabled", command=lambda: _open_path(last_outputs["audit"])
    )
    audit_btn.pack(side="left", padx=3)

    def export_html_ui():
        c = last_ctx_holder["ctx"]
        if c is None:
            return
        out_p = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML Report", "*.html")],
            initialfile="DXC_Firewall_Audit_Summary_%s.html" % c.report_date.strftime("%d-%m-%Y"),
        )
        if not out_p:
            return
        export_html_summary(c, out_p)
        _open_path(out_p)
        messagebox.showinfo("HTML Exported", "Executive Summary saved to:\n%s" % out_p)

    html_btn = ttk.Button(btn_bar, text="Executive HTML", state="disabled", command=export_html_ui)
    html_btn.pack(side="left", padx=3)

    def export_cleanup_ui():
        c = last_ctx_holder["ctx"]
        if c is None:
            return
        out_p = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel Workbook", "*.xlsx")],
            initialfile="Expiry_Cleanup_Report_%s.xlsx" % c.report_date.strftime("%d-%m-%Y"),
        )
        if not out_p:
            return
        export_expiry_cleanup_xlsx(c, out_p)
        _open_path(out_p)
        messagebox.showinfo("Exported", "Owner-grouped Expiry Cleanup report saved to:\n%s" % out_p)

    cleanup_btn = ttk.Button(btn_bar, text="Expiry Cleanup (.xlsx)", state="disabled", command=export_cleanup_ui)
    cleanup_btn.pack(side="left", padx=3)
    ttk.Button(
        btn_bar, text="Open Output", command=lambda: _open_path(last_outputs["folder"] or var["out"].get().strip())
    ).pack(side="left", padx=3)

    # 4. Bottom Split: Per-Firewall Breakdown + Console
    bot_split = tk.Frame(p_dash, bg="#F4F6FB")
    bot_split.grid(row=3, column=0, sticky="nsew")
    p_dash.rowconfigure(3, weight=1)
    bot_split.columnconfigure(0, weight=1)
    bot_split.columnconfigure(1, weight=1)
    bot_split.rowconfigure(0, weight=1)

    fw_card, fw_in = make_card(bot_split, "Firewall-Wise Audit Summary")
    fw_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
    fw_cols = ("Firewall Tab", "Rules", "YES", "NO", "REVIEW", "Risky")
    fw_tree = ttk.Treeview(fw_in, columns=fw_cols, show="headings", height=8)
    for c, w in zip(fw_cols, (125, 55, 50, 50, 60, 55)):
        fw_tree.column(c, width=w, anchor="w" if c == "Firewall Tab" else "center")
    make_sortable(fw_tree, fw_cols)
    fw_y = ttk.Scrollbar(fw_in, orient="vertical", command=fw_tree.yview)
    fw_tree.configure(yscrollcommand=fw_y.set)
    fw_tree.pack(side="left", fill="both", expand=True)
    fw_y.pack(side="right", fill="y")

    log_card, log_in = make_card(bot_split, "Audit Execution Log")
    log_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
    logbox = tk.Text(
        log_in, height=8, wrap="word", state="disabled", font=("Consolas", 9),
        bg="#0B1220", fg="#E2E8F0", insertbackground="#FFFFFF", relief="flat", padx=8, pady=6
    )
    log_scroll = ttk.Scrollbar(log_in, orient="vertical", command=logbox.yview)
    logbox.configure(yscrollcommand=log_scroll.set)
    logbox.pack(side="left", fill="both", expand=True)
    log_scroll.pack(side="right", fill="y")

    # =========================================================================
    # PAGE 2: AUDIT RESULTS
    # =========================================================================
    p_res = pages["results"]
    flt_card, flt_in = make_card(p_res, title=None, compact=True)
    flt_card.pack(fill="x", pady=(0, 5))

    flt_bar = tk.Frame(flt_in, bg="#FFFFFF")
    flt_bar.pack(fill="x", pady=(0, 4))
    tk.Label(flt_bar, text="PIR:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="left")
    flt_status = tk.StringVar(value="All")
    flt_combo = ttk.Combobox(
        flt_bar,
        textvariable=flt_status,
        values=["All", "YES", "NO", "REVIEW", "N/A", "Added", "Edited", "Removed", "Risky Only", "Expired Only", "Disabled Only", "Blank Description", "Deny / Drop Only"],
        state="readonly",
        width=14,
    )
    flt_combo.pack(side="left", padx=(3, 8))

    tk.Label(flt_bar, text="In:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="left")
    flt_field = tk.StringVar(value="All Fields")
    flt_field_combo = ttk.Combobox(
        flt_bar,
        textvariable=flt_field,
        values=["All Fields", "Source", "Destination", "Source & Destination", "Service", "RFC Match", "Date", "PIR ISSUE", "Root Cause", "Rule Name", "Tab", "Asset Owner"],
        state="readonly",
        width=12,
    )
    flt_field_combo.pack(side="left", padx=(3, 4))

    tk.Label(flt_bar, text="Cause:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="left", padx=(6, 0))
    flt_cause = tk.StringVar(value="All causes")
    flt_cause_combo = ttk.Combobox(flt_bar, textvariable=flt_cause, values=["All causes"], state="readonly", width=20)
    flt_cause_combo.bind("<<ComboboxSelected>>", lambda _e: populate_results())
    flt_combo.bind("<<ComboboxSelected>>", lambda _e: populate_results())
    flt_cause_combo.pack(side="left", padx=(3, 8))

    flt_search = tk.StringVar(value="")
    flt_search_ent = ttk.Entry(flt_bar, textvariable=flt_search, width=16)
    flt_search_ent.pack(side="left", padx=3)

    dt_bar = tk.Frame(flt_in, bg="#FFFFFF")
    dt_bar.pack(fill="x", pady=0)
    time_choices = ["%02d:%02d" % (h, m) for h in range(24) for m in (0, 30)] + ["23:59"]
    flt_from_date = tk.StringVar(value="")
    flt_from_time = tk.StringVar(value="00:00")
    flt_to_date = tk.StringVar(value="")
    flt_to_time = tk.StringVar(value="23:59")

    def open_cal_picker(target_var):
        top = tk.Toplevel(root)
        top.title("Select Date")
        top.resizable(False, False)
        top.configure(bg="#F4F6FB")
        try:
            cur_d = datetime.datetime.strptime(target_var.get().strip(), "%Y-%m-%d").date()
        except ValueError:
            cur_d = datetime.date.today()
        st_cal = {"y": cur_d.year, "m": cur_d.month}
        hdr_c = tk.Frame(top, bg="#0B1220", padx=8, pady=6)
        hdr_c.pack(fill="x")
        lbl_ym = tk.Label(hdr_c, text="", bg="#0B1220", fg="#FFFFFF", font=("Segoe UI", 10, "bold"), width=14)
        grid_c = tk.Frame(top, bg="#F4F6FB", padx=8, pady=8)

        def render_cal():
            for w in grid_c.winfo_children():
                w.destroy()
            lbl_ym.config(text="%s %d" % (calendar.month_abbr[st_cal["m"]], st_cal["y"]))
            for ci, dn in enumerate(("Mo", "Tu", "We", "Th", "Fr", "Sa", "Su")):
                tk.Label(grid_c, text=dn, bg="#F4F6FB", fg="#1E3A8A", font=("Segoe UI", 8, "bold"), width=3).grid(row=0, column=ci)
            for ri, week in enumerate(calendar.monthcalendar(st_cal["y"], st_cal["m"]), 1):
                for ci, day in enumerate(week):
                    if day == 0:
                        continue
                    d_str = "%04d-%02d-%02d" % (st_cal["y"], st_cal["m"], day)
                    tk.Button(
                        grid_c, text=str(day), width=3, bg="#FFFFFF", fg="#0B1220", relief="flat",
                        command=lambda ds=d_str: (target_var.set(ds), top.destroy()),
                    ).grid(row=ri, column=ci, padx=1, pady=1)

        def shift_m(delta):
            m, y = st_cal["m"] + delta, st_cal["y"]
            if m < 1:
                m, y = 12, y - 1
            elif m > 12:
                m, y = 1, y + 1
            st_cal["m"], st_cal["y"] = m, y
            render_cal()

        tk.Button(hdr_c, text="<", command=lambda: shift_m(-1), bg="#FF7A45", fg="#FFFFFF", relief="flat", width=3).pack(side="left")
        lbl_ym.pack(side="left", expand=True)
        tk.Button(hdr_c, text=">", command=lambda: shift_m(1), bg="#FF7A45", fg="#FFFFFF", relief="flat", width=3).pack(side="right")
        grid_c.pack()
        render_cal()

    tk.Label(dt_bar, text="From:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="left")
    from_date_cb = ttk.Combobox(dt_bar, textvariable=flt_from_date, values=[], width=10)
    from_date_cb.pack(side="left", padx=(3, 1))
    ttk.Button(dt_bar, text="Cal", width=3, command=lambda: open_cal_picker(flt_from_date)).pack(side="left", padx=(0, 2))
    from_time_cb = ttk.Combobox(dt_bar, textvariable=flt_from_time, values=time_choices, width=5)
    from_time_cb.pack(side="left", padx=(0, 8))

    tk.Label(dt_bar, text="To:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="left")
    to_date_cb = ttk.Combobox(dt_bar, textvariable=flt_to_date, values=[], width=10)
    to_date_cb.pack(side="left", padx=(3, 1))
    ttk.Button(dt_bar, text="Cal", width=3, command=lambda: open_cal_picker(flt_to_date)).pack(side="left", padx=(0, 2))
    to_time_cb = ttk.Combobox(dt_bar, textvariable=flt_to_time, values=time_choices, width=5)
    to_time_cb.pack(side="left", padx=(0, 6))

    res_page_state = {"page": 0, "size": 500}
    paged_results = []
    flt_count_var = tk.StringVar(value="0 rules")
    ttk.Button(flt_bar, text="Next ▶", width=7, command=lambda: _step_res_page(1)).pack(side="right", padx=(2, 0))
    ttk.Button(flt_bar, text="◀ Prev", width=7, command=lambda: _step_res_page(-1)).pack(side="right", padx=(4, 0))
    tk.Label(flt_bar, textvariable=flt_count_var, bg="#FFFFFF", fg="#1E3A8A", font=("Segoe UI", 8, "bold")).pack(side="right", padx=(6, 0))

    res_card, res_in = make_card(p_res, title=None, compact=True)
    res_card.pack(fill="both", expand=True)

    res_cols = (
        "Tab", "Rule Name", "RFC Match", "Date", "Source", "Destination",
        "Service", "PIR ISSUE", "Root Cause", "Risky", "Expiry", "Asset Owner", "Detail",
    )
    res_col_idx = dict((c, i) for i, c in enumerate(res_cols))
    tree_wrap = tk.Frame(res_in, bg="#FFFFFF")
    tree_wrap.pack(fill="both", expand=True)
    res_tree = ttk.Treeview(tree_wrap, columns=res_cols, show="headings")
    res_widths = {
        "Tab": 85, "Rule Name": 150, "RFC Match": 100, "Date": 125,
        "Source": 170, "Destination": 170, "Service": 130, "PIR ISSUE": 80,
        "Root Cause": 190, "Risky": 75, "Expiry": 105, "Asset Owner": 150, "Detail": 260,
    }
    for c in res_cols:
        res_tree.column(c, width=res_widths[c], anchor="w")
    make_sortable(res_tree, res_cols)
    res_tree.tag_configure("YES", background="#FEE2E2")
    res_tree.tag_configure("NO", background="#DCFCE7")
    res_tree.tag_configure("REVIEW", background="#FEF3C7")
    res_tree.tag_configure("N/A", background="#F1F5F9")
    rs_y = ttk.Scrollbar(tree_wrap, orient="vertical", command=res_tree.yview)
    rs_x = ttk.Scrollbar(tree_wrap, orient="horizontal", command=res_tree.xview)
    res_tree.configure(yscrollcommand=rs_y.set, xscrollcommand=rs_x.set)
    rs_y.pack(side="right", fill="y")
    rs_x.pack(side="bottom", fill="x")
    res_tree.pack(side="left", fill="both", expand=True)

    cached_results = []
    filtered_results = []
    res_iid_uid = {}

    def populate_results(*_):
        for item in res_tree.get_children():
            res_tree.delete(item)
        filtered_results.clear()
        paged_results.clear()
        res_iid_uid.clear()
        res_page_state["page"] = 0
        want = flt_status.get()
        field_name = flt_field.get()
        qtxt = flt_search.get().strip().lower()

        def _bound_dt(d_str, t_str, default_hm):
            ds = d_str.strip()
            if not ds:
                return None
            ts = (t_str.strip() or default_hm)[:5]
            for fmt in ("%Y-%m-%d %H:%M", "%d-%m-%Y %H:%M", "%d/%m/%Y %H:%M"):
                try:
                    return datetime.datetime.strptime(ds + " " + ts, fmt)
                except ValueError:
                    continue
            return None

        dt_from = _bound_dt(flt_from_date.get(), flt_from_time.get(), "00:00")
        dt_to = _bound_dt(flt_to_date.get(), flt_to_time.get(), "23:59")

        want_cause = flt_cause.get()
        for row_data, tag, r_dt, r_flags in cached_results:
            pir_val = row_data[res_col_idx["PIR ISSUE"]]
            if want_cause not in ("", "All causes") and row_data[res_col_idx["Root Cause"]] != want_cause:
                continue
            risky_val = row_data[res_col_idx["Risky"]]
            exp_txt = str(row_data[res_col_idx["Expiry"]])
            if want == "Risky Only" and not risky_val:
                continue
            elif want == "Expired Only" and "EXPIRED" not in exp_txt.upper():
                continue
            elif want == "Disabled Only" and not r_flags.get("disabled"):
                continue
            elif want == "Blank Description" and not r_flags.get("no_desc"):
                continue
            elif want == "Deny / Drop Only" and not r_flags.get("deny"):
                continue
            elif want == "Added" and r_flags.get("change_type") != "added":
                continue
            elif want == "Edited" and r_flags.get("change_type") != "edited":
                continue
            elif want == "Removed" and r_flags.get("change_type") not in ("removed", "deleted"):
                continue
            elif want not in (
                "All", "Added", "Edited", "Removed", "Risky Only",
                "Expired Only", "Disabled Only", "Blank Description", "Deny / Drop Only"
            ) and pir_val != want:
                continue
            if dt_from is not None and (r_dt is None or r_dt < dt_from):
                continue
            if dt_to is not None and (r_dt is None or r_dt > dt_to):
                continue
            if qtxt:
                if field_name == "All Fields":
                    if not any(qtxt in str(x).lower() for x in row_data):
                        continue
                elif field_name == "Source & Destination":
                    both_sd = (
                        str(row_data[res_col_idx["Source"]])
                        + " "
                        + str(row_data[res_col_idx["Destination"]])
                    ).lower()
                    if qtxt not in both_sd:
                        continue
                else:
                    idx_f = res_col_idx.get(field_name)
                    if idx_f is not None and qtxt not in str(row_data[idx_f]).lower():
                        continue
            filtered_results.append(row_data)
            paged_results.append((row_data, tag, r_flags.get("uid")))
        _render_res_page()

    def _step_res_page(delta):
        total_p = max(1, (len(paged_results) + res_page_state["size"] - 1) // res_page_state["size"])
        np = max(0, min(total_p - 1, res_page_state["page"] + delta))
        if np != res_page_state["page"]:
            res_page_state["page"] = np
            _render_res_page()

    def _render_res_page():
        for item in res_tree.get_children():
            res_tree.delete(item)
        res_iid_uid.clear()
        psz = res_page_state["size"]
        total_m = len(paged_results)
        total_p = max(1, (total_m + psz - 1) // psz)
        pg = min(res_page_state["page"], total_p - 1)
        res_page_state["page"] = pg
        lo = pg * psz
        hi = min(lo + psz, total_m)
        for row_data, tag, r_uid in paged_results[lo:hi]:
            _iid = res_tree.insert("", "end", values=row_data, tags=(tag,))
            res_iid_uid[_iid] = r_uid
        flt_count_var.set("Showing %d-%d of %d matched (%d total) | Page %d/%d" % (
            (lo + 1) if total_m else 0, hi, total_m, len(cached_results), pg + 1, total_p
        ))

    def clear_filters():
        flt_status.set("All")
        flt_cause.set("All causes")
        flt_field.set("All Fields")
        flt_search.set("")
        flt_from_date.set("")
        flt_from_time.set("00:00")
        flt_to_date.set("")
        flt_to_time.set("23:59")
        populate_results()

    ttk.Button(flt_bar, text="Search", style="DXC.TButton", command=lambda: populate_results()).pack(side="left", padx=4)
    ttk.Button(flt_bar, text="Clear", width=7, command=clear_filters).pack(side="left", padx=2)
    flt_search_ent.bind("<Return>", populate_results)
    for w in (from_date_cb, from_time_cb, to_date_cb, to_time_cb):
        w.bind("<Return>", populate_results)

    def jump_to_results(filter_val):
        flt_status.set(filter_val)
        populate_results()
        select_page("results")

    ttk.Button(btn_bar, text="Deviations (YES)", style="Sec.TButton", command=lambda: jump_to_results("YES")).pack(
        side="right", padx=3
    )
    ttk.Button(btn_bar, text="High-Risk Rules", style="Sec.TButton", command=lambda: jump_to_results("Risky Only")).pack(
        side="right", padx=3
    )

    def inspect_rule_popup(event=None):
        sel = res_tree.selection()
        if not sel:
            return
        vals = res_tree.item(sel[0], "values")
        if not vals:
            return
        _c = last_ctx_holder["ctx"]
        _uid = res_iid_uid.get(sel[0])
        _r = next((x for x in _c.rules if x.uid == _uid), None) if _c else None
        _v = _c.verdicts[_r.uid] if _r is not None else None
        rv = dict(zip(res_cols, vals))
        stv = str(rv.get("PIR ISSUE", ""))
        chip = {"YES": (UI["bad_soft"], UI["bad"], "PIR DEVIATION"),
                "NO": (UI["ok_soft"], UI["ok"], "COMPLIANT"),
                "REVIEW": (UI["warn_soft"], UI["warn"], "NEEDS REVIEW")}.get(stv, (UI["na_soft"], UI["muted"], stv or "N/A"))

        pop = tk.Toplevel(root)
        pop.title("Rule Inspector — %s" % rv.get("Rule Name", ""))
        pop.geometry("%dx%d" % (_px(860), _px(640)))
        pop.minsize(_px(640), _px(420))
        pop.configure(bg=UI["bg"])
        pop.transient(root)
        pop.bind("<Escape>", lambda _e: pop.destroy())

        head = tk.Frame(pop, bg=UI["card"], padx=18, pady=14)
        head.pack(fill="x")
        tk.Frame(pop, bg=chip[1], height=3).pack(fill="x")
        top_l = tk.Frame(head, bg=UI["card"])
        top_l.pack(side="left", fill="x", expand=True)
        tk.Label(top_l, text="%s  •  %s" % (rv.get("Tab", ""), rv.get("RFC Match", "") or "no RFC"),
                 bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8, "bold")).pack(anchor="w")
        tk.Label(top_l, text=rv.get("Rule Name", ""), bg=UI["card"], fg=UI["ink"],
                 font=("Segoe UI", 15, "bold")).pack(anchor="w")
        cause_txt = rv.get("Root Cause", "")
        if cause_txt:
            tk.Label(top_l, text="Root cause: " + cause_txt, bg=UI["card"], fg=chip[1],
                     font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(2, 0))
        tk.Label(head, text=chip[2], bg=chip[0], fg=chip[1], font=("Segoe UI", 9, "bold"),
                 padx=12, pady=5).pack(side="right", anchor="n")
        if _v is not None and _v.confidence:
            conf_col = {"High": UI["ok"], "Medium": UI["warn"], "Low": UI["bad"]}.get(_v.confidence, UI["muted"])
            tk.Label(head, text="Confidence: %s" % _v.confidence, bg=UI["card"], fg=conf_col,
                     font=("Segoe UI", 8, "bold"), padx=10).pack(side="right", anchor="n", pady=6)

        # key facts grid
        facts = tk.Frame(pop, bg=UI["bg"], padx=14, pady=10)
        facts.pack(fill="x")
        for i, key in enumerate(("Source", "Destination", "Service", "Date", "Risky", "Expiry", "Asset Owner")):
            cell = tk.Frame(facts, bg=UI["card"], padx=10, pady=6, highlightthickness=1, highlightbackground=UI["border"])
            cell.grid(row=i // 4, column=i % 4, sticky="nsew", padx=4, pady=4)
            facts.columnconfigure(i % 4, weight=1)
            tk.Label(cell, text=key.upper(), bg=UI["card"], fg=UI["faint"], font=("Segoe UI", 7, "bold")).pack(anchor="w")
            tk.Label(cell, text=str(rv.get(key, "")) or "—", bg=UI["card"], fg=UI["ink"], font=("Segoe UI", 9),
                     wraplength=_px(180), justify="left").pack(anchor="w")

        ib = tk.Frame(pop, bg=UI["bg"], padx=18, pady=10)
        ib.pack(fill="x", side="bottom")  # packed before the body so it is never pushed off-screen
        body = tk.Frame(pop, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"])
        body.pack(fill="both", expand=True, padx=18, pady=(0, 8))
        box = tk.Text(body, wrap="word", font=("Segoe UI", 9), bg=UI["card"], fg=UI["text"], padx=14, pady=12,
                      relief="flat", bd=0, spacing1=2, spacing3=4)
        bsc = ttk.Scrollbar(body, orient="vertical", command=box.yview)
        box.configure(yscrollcommand=bsc.set)
        bsc.pack(side="right", fill="y")
        box.pack(fill="both", expand=True)
        box.tag_configure("h", font=("Segoe UI", 10, "bold"), foreground=UI["ink"], spacing1=8, spacing3=6)
        box.tag_configure("PASS", foreground=UI["ok"], font=("Segoe UI", 9, "bold"))
        box.tag_configure("FAIL", foreground=UI["bad"], font=("Segoe UI", 9, "bold"))
        box.tag_configure("INFO", foreground=UI["primary"], font=("Segoe UI", 9, "bold"))
        box.tag_configure("step", font=("Segoe UI", 9, "bold"), foreground=UI["text"])
        box.tag_configure("muted", foreground=UI["muted"])
        box.insert("end", "Finding\n", "h")
        box.insert("end", (rv.get("Detail", "") or "—") + "\n")
        if _v is not None:
            box.insert("end", "Why — step by step\n", "h")
            for _st, _res, _d in explain_verdict(_r, _v):
                icon = {"PASS": "✓", "FAIL": "✗"}.get(_res, "•")
                box.insert("end", "  %s %-5s " % (icon, _res), _res)
                box.insert("end", _st, "step")
                box.insert("end", "   %s\n" % _d, "muted")
            if _v.notes:
                box.insert("end", "Notes\n", "h")
                for n_txt in _v.notes:
                    box.insert("end", "  • %s\n" % n_txt)
            if _v.confidence_why:
                box.insert("end", "Confidence basis\n", "h")
                box.insert("end", "  %s\n" % _v.confidence_why, "muted")
        box.configure(state="disabled")

        def _copy_evidence():
            txt = "\n".join("%s: %s" % (k, rv.get(k, "")) for k in res_cols)
            if _v is not None:
                txt += "\n\nWHY:\n" + "\n".join("[%s] %s - %s" % (b2, a2, c2) for a2, b2, c2 in explain_verdict(_r, _v))
            root.clipboard_clear()
            root.clipboard_append(txt)
            toast("Evidence copied", "Rule details and step-by-step checks are on the clipboard.", "ok")

        ttk.Button(ib, text="Close  (Esc)", command=pop.destroy).pack(side="right")
        if _r is not None:
            ttk.Button(ib, text="Override verdict…", style="DXC.TButton",
                       command=lambda: (pop.destroy(), override_rule_ui())).pack(side="right", padx=8)
        ttk.Button(ib, text="📋  Copy evidence", command=_copy_evidence).pack(side="left")

    def _ov_path():
        c = last_ctx_holder["ctx"]
        f = ((c.cfg if c else load_config()).get("review") or {}).get("overrides_file") or OVERRIDES_FILE
        return f if os.path.isabs(f) else os.path.join(tool_dir(), f)

    def _ov_user():
        return (logged_in_user["name"] or var["operator"].get() or default_operator() or "").strip()

    def _require_role(allowed_roles, action_label):
        if not load_auth()["enabled"]:
            return True
        u = _ov_user()
        role = get_user_role(u)
        if role not in allowed_roles:
            messagebox.showwarning(
                "Permission Denied",
                "Your role (%s) cannot perform: %s.\nRequired role: %s."
                % (role, action_label, " or ".join(allowed_roles)),
            )
            return False
        return True

    def override_rule_ui():
        if not _require_role(("Admin", "Analyst"), "Override Verdict"):
            return
        c = last_ctx_holder["ctx"]
        sel = res_tree.selection()
        if not c or not sel:
            return
        uid = res_iid_uid.get(sel[0])
        rule = next((x for x in c.rules if x.uid == uid), None)
        if rule is None:
            return
        v = c.verdicts[rule.uid]
        user = _ov_user()
        if not user:
            messagebox.showwarning("Operator needed", "Set the Operator User ID first: overrides record who made them.")
            return
        need_appr = (c.cfg.get("review") or {}).get("require_approval", True)
        pop = tk.Toplevel(root)
        pop.title("Override verdict — %s" % rule.name)
        pop.geometry("620x470")
        pop.configure(bg="#F5F7FB")
        pop.transient(root)
        frm = tk.Frame(pop, bg="#F5F7FB", padx=18, pady=14)
        frm.pack(fill="both", expand=True)
        tk.Label(frm, text="Rule %s  (%s, row %s)" % (rule.name, rule.tab, rule.tab_row),
                 bg="#F5F7FB", fg="#0B1220", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        tk.Label(frm, text="Tool verdict: PIR ISSUE = %s   |   Confidence: %s" % (v.tool_status or v.status, v.confidence),
                 bg="#F5F7FB", fg="#334155").pack(anchor="w", pady=(2, 8))
        tk.Label(frm, text=v.detail[:400], wraplength=570, justify="left",
                 bg="#FFFFFF", fg="#334155", padx=8, pady=6).pack(fill="x")
        fst = tk.StringVar(value="NO" if v.status in ("YES", "REVIEW") else "YES")
        frs = tk.StringVar(value=OVERRIDE_REASONS[0])
        fexp = tk.StringVar(value="")
        row1 = tk.Frame(frm, bg="#F5F7FB"); row1.pack(fill="x", pady=(12, 4))
        tk.Label(row1, text="Final PIR ISSUE", bg="#F5F7FB", width=16, anchor="w").pack(side="left")
        ttk.Combobox(row1, textvariable=fst, values=FINAL_STATUSES, state="readonly", width=10).pack(side="left")
        row2 = tk.Frame(frm, bg="#F5F7FB"); row2.pack(fill="x", pady=4)
        tk.Label(row2, text="Reason", bg="#F5F7FB", width=16, anchor="w").pack(side="left")
        ttk.Combobox(row2, textvariable=frs, values=OVERRIDE_REASONS, state="readonly", width=46).pack(side="left")
        tk.Label(frm, text="Comment / evidence (required)", bg="#F5F7FB").pack(anchor="w", pady=(8, 2))
        cbox = tk.Text(frm, height=5, wrap="word", font=("Segoe UI", 9))
        cbox.pack(fill="x")
        row3 = tk.Frame(frm, bg="#F5F7FB"); row3.pack(fill="x", pady=6)
        tk.Label(row3, text="Expires (DD-MM-YYYY, optional)", bg="#F5F7FB").pack(side="left")
        tk.Entry(row3, textvariable=fexp, width=14).pack(side="left", padx=6)
        tk.Label(frm, text=("Saved as PROPOSED. A different user must approve it before it is used (maker-checker)."
                            if need_appr else "Saved as APPROVED (review.require_approval is off)."),
                 bg="#F5F7FB", fg="#B45309", wraplength=570, justify="left").pack(anchor="w", pady=4)

        def save():
            com = cbox.get("1.0", "end").strip()
            if not com:
                messagebox.showwarning("Comment needed", "Write why the tool verdict is wrong (evidence).", parent=pop)
                return
            try:
                path = _ov_path()
                data = load_overrides(path)
                data["overrides"].append(new_override(
                    rule, fst.get(), frs.get(), com, user,
                    "proposed" if need_appr else "approved", fexp.get()))
                save_overrides(data, path)
            except (AuditError, OSError) as e:
                messagebox.showerror("Override not saved", str(e), parent=pop)
                return
            pop.destroy()
            if not need_appr and last_ctx_holder["ctx"] is not None:
                if messagebox.askyesno(
                    "Override Applied",
                    "Saved as APPROVED to %s.\n\nRe-export Daily Consolidated and Audit workbooks now?" % path,
                ):
                    reexport_with_overrides_ui()
            else:
                messagebox.showinfo(
                    "Override saved",
                    "Saved to %s.\nApprove it in Review Overrides (if maker-checker is ON) and click Re-Export Workbooks." % path,
                )

        bt = tk.Frame(frm, bg="#F5F7FB"); bt.pack(fill="x", pady=(10, 0))
        tk.Button(bt, text="Save override", command=save, bg="#1D4ED8", fg="#FFFFFF", relief="flat", padx=14, pady=4).pack(side="right")
        tk.Button(bt, text="Cancel", command=pop.destroy, relief="flat", padx=14, pady=4).pack(side="right", padx=8)

    def review_overrides_ui():
        if not _require_role(("Admin", "Analyst"), "Review / Approve Overrides"):
            return
        path = _ov_path()
        try:
            data = load_overrides(path)
        except AuditError as e:
            messagebox.showerror("Overrides", str(e))
            return
        user = _ov_user()
        pop = tk.Toplevel(root)
        pop.title("Reviewer overrides — %s" % path)
        pop.geometry("980x420")
        cols = ("State", "Tab", "Rule", "Final", "Reason", "Comment", "By", "At", "Approved by")
        tv = ttk.Treeview(pop, columns=cols, show="headings")
        for cn, w in zip(cols, (80, 80, 150, 60, 170, 220, 80, 120, 90)):
            tv.heading(cn, text=cn); tv.column(cn, width=w, anchor="w")
        tv.pack(fill="both", expand=True, padx=10, pady=10)

        def fill():
            for it in tv.get_children():
                tv.delete(it)
            for ov in data["overrides"]:
                tv.insert("", "end", iid=ov["id"], values=(
                    ov.get("state"), ov.get("tab"), ov.get("rule"), ov.get("final_status"),
                    ov.get("reason"), ov.get("comment"), ov.get("by"), ov.get("at"), ov.get("approved_by")))

        def act(new_state):
            sel = tv.selection()
            if not sel:
                return
            ov = next(o for o in data["overrides"] if o["id"] == sel[0])
            if new_state == "approved":
                if ov.get("state") != "proposed":
                    messagebox.showwarning("Approve", "Only PROPOSED overrides can be approved.", parent=pop)
                    return
                if not user or user.lower() == (ov.get("by") or "").lower():
                    messagebox.showwarning("Maker-checker", "The person who proposed an override cannot approve it.", parent=pop)
                    return
                ov["approved_by"] = user
                ov["approved_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            else:
                ov["closed_by"] = user
            ov["state"] = new_state
            save_overrides(data, path)
            fill()

        bt = tk.Frame(pop); bt.pack(fill="x", padx=10, pady=(0, 10))
        tk.Label(bt, text="Signed in as: %s" % (user or "(not set)")).pack(side="left")
        tk.Button(bt, text="Revoke", command=lambda: act("revoked")).pack(side="right", padx=4)
        tk.Button(bt, text="Reject", command=lambda: act("rejected")).pack(side="right", padx=4)
        tk.Button(bt, text="Approve", command=lambda: act("approved")).pack(side="right", padx=4)
        tk.Button(
            bt,
            text="Re-Export Workbooks",
            command=lambda: (pop.destroy(), reexport_with_overrides_ui()),
        ).pack(side="right", padx=8)
        fill()

    ctx_menu = tk.Menu(root, tearoff=0)

    def _copy_sel(mode):
        sel = res_tree.selection()
        if not sel:
            return
        vals = res_tree.item(sel[0], "values")
        if not vals:
            return
        if mode == "rfc":
            txt = str(vals[res_col_idx["RFC Match"]])
        elif mode == "flow":
            txt = "%s -> %s (%s)" % (
                vals[res_col_idx["Source"]], vals[res_col_idx["Destination"]], vals[res_col_idx["Service"]],
            )
        else:
            txt = "\n".join("%s: %s" % (c, v) for c, v in zip(res_cols, vals) if str(v).strip())
        root.clipboard_clear()
        root.clipboard_append(txt)

    ctx_menu.add_command(label="Inspect Rule Detail", command=inspect_rule_popup)
    ctx_menu.add_command(label="Override Verdict (False Positive)...", command=lambda: override_rule_ui())
    ctx_menu.add_command(label="Review / Approve Overrides...", command=lambda: review_overrides_ui())
    ctx_menu.add_separator()
    ctx_menu.add_command(label="Copy Rule Summary", command=lambda: _copy_sel("summary"))
    ctx_menu.add_command(label="Copy RFC Number", command=lambda: _copy_sel("rfc"))
    ctx_menu.add_command(label="Copy Source / Dest / Service", command=lambda: _copy_sel("flow"))

    def show_ctx_menu(event):
        iid = res_tree.identify_row(event.y)
        if iid:
            res_tree.selection_set(iid)
            ctx_menu.tk_popup(event.x_root, event.y_root)

    res_tree.bind("<Double-1>", inspect_rule_popup)
    res_tree.bind("<Button-3>", show_ctx_menu)
    res_tree.bind("<Button-2>", show_ctx_menu)

    def export_filtered_csv():
        if not filtered_results:
            messagebox.showwarning("No Data", "No filtered rules to export.")
            return
        out_p = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV File", "*.csv")], initialfile="Filtered_Audit_Results.csv"
        )
        if not out_p:
            return
        with open(out_p, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(res_cols)
            for row_data in filtered_results:
                w.writerow([csv_safe(v) for v in row_data])
        messagebox.showinfo("Exported", "Saved %d row(s) to:\n%s" % (len(filtered_results), out_p))

    def export_filtered_xlsx(exceptions_only=False):
        rows_to_exp = (
            [r for r, _, _, _ in cached_results if r[res_col_idx["PIR ISSUE"]] in ("YES", "REVIEW") or bool(r[res_col_idx["Risky"]])]
            if exceptions_only
            else list(filtered_results)
        )
        if not rows_to_exp:
            messagebox.showwarning("No Data", "No matching rules to export.")
            return
        out_p = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel Workbook", "*.xlsx")],
            initialfile="Audit_Exceptions.xlsx" if exceptions_only else "Filtered_Audit_Results.xlsx",
        )
        if not out_p:
            return
        bk = Book()
        ws = bk.sheet("Exceptions" if exceptions_only else "Filtered Results")
        title_block(
            ws,
            "DXC Technology — %s" % ("Audit Exceptions Report" if exceptions_only else "Filtered Audit Results"),
            ["Exported %s | %d rule(s)" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), len(rows_to_exp))],
        )
        table(
            ws, 4, list(res_cols), rows_to_exp, [12, 24, 18, 18, 28, 28, 22, 12, 12, 14, 26, 48],
            status_cols=(res_col_idx["PIR ISSUE"] + 1,), center_cols=(res_col_idx["PIR ISSUE"] + 1,),
        )
        ws.fit = True
        bk.save(out_p)
        messagebox.showinfo("Exported", "Saved %d row(s) to:\n%s" % (len(rows_to_exp), out_p))

    def reexport_with_overrides_ui():
        c = last_ctx_holder["ctx"]
        if c is None:
            messagebox.showwarning("No Audit", "Run an audit first before re-exporting with overrides.")
            return
        c.cfg = load_config()
        out_d = last_outputs["folder"] or var["out"].get().strip() or os.path.join(tool_dir(), "output")
        try:
            outs = reexport_with_overrides(c, out_d)
        except (AuditError, OSError) as e:
            messagebox.showerror("Re-Export Failed", str(e))
            return
        _apply_ctx_to_gui(c, outs)
        st = collections.Counter(c.verdicts[r.uid].status for r in c.rules)
        messagebox.showinfo(
            "Workbooks Re-Exported",
            "Updated workbooks written with latest overrides:\n%s\n\nYES %d | NO %d | REVIEW %d"
            % ("\n".join(outs), st["YES"], st["NO"], st["REVIEW"]),
        )

    ttk.Button(dt_bar, text="Override Verdict...", style="Sec.TButton", command=override_rule_ui).pack(side="left", padx=(6, 2))
    ttk.Button(dt_bar, text="Review Overrides...", command=review_overrides_ui).pack(side="left", padx=2)
    ttk.Button(dt_bar, text="Re-Export Workbooks", style="DXC.TButton", command=reexport_with_overrides_ui).pack(side="left", padx=2)
    ttk.Button(dt_bar, text="Exceptions (.xlsx)", command=lambda: export_filtered_xlsx(True)).pack(side="right", padx=2)
    ttk.Button(dt_bar, text="Excel (.xlsx)", command=lambda: export_filtered_xlsx(False)).pack(side="right", padx=2)
    ttk.Button(dt_bar, text="CSV", command=export_filtered_csv).pack(side="right", padx=2)
    tk.Label(dt_bar, text="Export:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="right", padx=(4, 2))

    # =========================================================================
    # PAGE 2B: COMPLIANCE (ISO/IEC 27001:2022, PCI DSS v4.0.1, NIST 800-53)
    # =========================================================================
    p_comp = pages["comp"]
    c_top_card, c_top_in = make_card(p_comp, title=None, compact=True)
    c_top_card.pack(fill="x", pady=(0, 6))

    tk.Label(c_top_in, text="Framework:", bg="#FFFFFF", font=("Segoe UI", 9, "bold")).pack(side="left")
    v_comp_fw = tk.StringVar(value=load_config().get("compliance_framework", "all"))
    comp_fw_cb = ttk.Combobox(
        c_top_in, textvariable=v_comp_fw, values=["all", "iso", "pci", "nist", "off"], state="readonly", width=10
    )
    comp_fw_cb.pack(side="left", padx=(4, 10))
    tk.Label(
        c_top_in,
        text="Click any control row below to drill into impacted rules  •  Right-click rules to copy or inspect",
        bg="#FFFFFF",
        fg="#475569",
        font=("Segoe UI", 8, "bold"),
    ).pack(side="left")

    def export_comp_xlsx_ui():
        c = last_ctx_holder["ctx"]
        if c is None:
            messagebox.showwarning("No Audit", "Run an audit first to export the Compliance Report.")
            return
        out_p = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel Workbook", "*.xlsx")],
            initialfile="Compliance_Audit_Report_%s.xlsx" % c.report_date.strftime("%d-%m-%Y"),
        )
        if not out_p:
            return
        export_compliance_xlsx(c, out_p, v_comp_fw.get())
        _open_path(out_p)
        messagebox.showinfo("Exported", "Compliance report saved to:\n%s" % out_p)

    def export_comp_html_ui():
        c = last_ctx_holder["ctx"]
        if c is None:
            messagebox.showwarning("No Audit", "Run an audit first.")
            return
        out_p = filedialog.asksaveasfilename(
            defaultextension=".html", filetypes=[("HTML Report", "*.html")],
            initialfile="Compliance_Executive_Brief_%s.html" % c.report_date.strftime("%d-%m-%Y"),
        )
        if out_p:
            export_compliance_html(c, out_p, v_comp_fw.get())
            _open_path(out_p)
            messagebox.showinfo("Exported", "Compliance HTML brief saved to:\n%s" % out_p)

    def export_comp_csv_ui():
        if not comp_cache["shown_rows"]:
            messagebox.showwarning("No Rules", "No impacted rules to export.")
            return
        out_p = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV File", "*.csv")],
            initialfile="Compliance_Impacted_Rules.csv",
        )
        if out_p:
            with open(out_p, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.writer(f)
                w.writerow(cr_cols)
                for row_v in comp_cache["shown_rows"]:
                    w.writerow([csv_safe(v) for v in row_v])
            messagebox.showinfo("Exported", "Saved %d rule(s) to:\n%s" % (len(comp_cache["shown_rows"]), out_p))

    def export_comp_json_ui():
        c = last_ctx_holder["ctx"]
        if c is None:
            messagebox.showwarning("No Audit", "Run an audit first.")
            return
        out_p = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON Evidence", "*.json")],
            initialfile="Compliance_Evidence_%s.json" % c.report_date.strftime("%d-%m-%Y"),
        )
        if out_p:
            export_compliance_json(c, out_p, v_comp_fw.get())
            messagebox.showinfo("Exported", "Compliance JSON evidence saved to:\n%s" % out_p)

    def copy_remediation_plan():
        c = last_ctx_holder["ctx"]
        if c is None:
            return
        sc_rows, _ = compliance_evaluate(c, v_comp_fw.get())
        lines = ["DXC Firewall Compliance Remediation Plan (%s):" % c.report_date.strftime("%d-%b-%Y")]
        for r in sc_rows:
            if r[5] != "PASS":
                lines.append("- [%s] %s %s (%s): %d rule(s) -> %s" % (r[5], r[0], r[1], r[2], r[4], r[6]))
        txt = "\n".join(lines)
        root.clipboard_clear()
        root.clipboard_append(txt)
        messagebox.showinfo("Copied", "Copied remediation summary (%d line(s)) to clipboard." % (len(lines) - 1))

    ttk.Button(c_top_in, text="JSON", command=export_comp_json_ui).pack(side="right", padx=2)
    ttk.Button(c_top_in, text="CSV", command=export_comp_csv_ui).pack(side="right", padx=2)
    ttk.Button(c_top_in, text="HTML Brief", command=export_comp_html_ui).pack(side="right", padx=2)
    ttk.Button(c_top_in, text="Excel (.xlsx)", style="DXC.TButton", command=export_comp_xlsx_ui).pack(side="right", padx=2)
    ttk.Button(c_top_in, text="Copy Remediation Plan", command=copy_remediation_plan).pack(side="right", padx=(2, 8))

    c_kpi_strip = tk.Frame(p_comp, bg="#F4F6FB")
    c_kpi_strip.pack(fill="x", pady=(0, 6))
    c_kpi_vars = {}
    for idx, (ck, ct, ca, cb) in enumerate([
        ("total", "CONTROLS EVALUATED", "#2563EB", "#EFF6FF"),
        ("pass", "PASSING CONTROLS", "#16A34A", "#F0FDF4"),
        ("fail", "FAILED CONTROLS", "#DC2626", "#FEF2F2"),
        ("score", "CONTROL SCORE", "#FF7A45", "#FFF7ED"),
    ]):
        c_kpi_strip.columnconfigure(idx, weight=1)
        cc = tk.Frame(c_kpi_strip, bg="#FFFFFF", highlightbackground="#D5E2F4", highlightthickness=1)
        cc.grid(row=0, column=idx, sticky="ew", padx=(0 if idx == 0 else 5, 0 if idx == 3 else 5))
        tk.Frame(cc, bg=ca, height=3).pack(fill="x")
        cb_f = tk.Frame(cc, bg=cb, padx=10, pady=5)
        cb_f.pack(fill="both", expand=True)
        c_kpi_vars[ck] = tk.StringVar(value="—")
        tk.Label(cb_f, text=ct, bg=cb, fg="#475569", font=("Segoe UI", 8, "bold")).pack(anchor="w")
        tk.Label(cb_f, textvariable=c_kpi_vars[ck], bg=cb, fg=ca, font=("Segoe UI", 16, "bold")).pack(anchor="w")

    # Top Scorecard Card (compact height=6)
    c_tbl_card, c_tbl_in = make_card(p_comp, "Compliance Control Scorecard (Click a Control to Drill Down)", compact=True)
    c_tbl_card.pack(fill="x", pady=(0, 6))
    c_cols = ("Framework", "Control ID", "Control Area", "Trigger Condition", "Impacted Rules", "Status", "Guidance")
    c_tree = ttk.Treeview(c_tbl_in, columns=c_cols, show="headings", height=6)
    for col, w in zip(c_cols, (145, 115, 165, 195, 95, 75, 290)):
        c_tree.column(col, width=w, anchor="center" if col in ("Impacted Rules", "Status") else "w")
    make_sortable(c_tree, c_cols)
    c_tree.tag_configure("PASS", background="#DCFCE7")
    c_tree.tag_configure("FAIL", background="#FEE2E2")
    c_tree.tag_configure("REVIEW", background="#FEF3C7")
    cs_y = ttk.Scrollbar(c_tbl_in, orient="vertical", command=c_tree.yview)
    c_tree.configure(yscrollcommand=cs_y.set)
    cs_y.pack(side="right", fill="y")
    c_tree.pack(side="left", fill="both", expand=True)

    # Bottom Interactive Impacted Rules Card
    cr_card, cr_in = make_card(p_comp, title=None, compact=True)
    cr_card.pack(fill="both", expand=True)
    cr_bar = tk.Frame(cr_in, bg="#FFFFFF")
    cr_bar.pack(fill="x", pady=(0, 4))
    cr_hdr_var = tk.StringVar(value="Impacted Rules: Select a control above or click \"Show All Impacted\"")
    tk.Label(cr_bar, textvariable=cr_hdr_var, bg="#FFFFFF", fg="#1E3A8A", font=("Segoe UI", 9, "bold")).pack(side="left")

    cr_cols = (
        "Tab", "Rule Name", "RFC Match", "Source", "Destination",
        "Service", "PIR ISSUE", "Risky", "Expiry", "Asset Owner", "Control Ref", "Recommended Action",
    )
    cr_idx = dict((c, i) for i, c in enumerate(cr_cols))
    cr_wrap = tk.Frame(cr_in, bg="#FFFFFF")
    cr_wrap.pack(fill="both", expand=True)
    c_rule_tree = ttk.Treeview(cr_wrap, columns=cr_cols, show="headings")
    cr_widths = {
        "Tab": 80, "Rule Name": 145, "RFC Match": 95, "Source": 145, "Destination": 145,
        "Service": 115, "PIR ISSUE": 75, "Risky": 75, "Expiry": 95, "Asset Owner": 130,
        "Control Ref": 165, "Recommended Action": 240,
    }
    for col in cr_cols:
        c_rule_tree.column(col, width=cr_widths[col], anchor="w")
    make_sortable(c_rule_tree, cr_cols)
    c_rule_tree.tag_configure("YES", background="#FEE2E2")
    c_rule_tree.tag_configure("NO", background="#DCFCE7")
    c_rule_tree.tag_configure("REVIEW", background="#FEF3C7")
    c_rule_tree.tag_configure("N/A", background="#F1F5F9")
    crs_y = ttk.Scrollbar(cr_wrap, orient="vertical", command=c_rule_tree.yview)
    crs_x = ttk.Scrollbar(cr_wrap, orient="horizontal", command=c_rule_tree.xview)
    c_rule_tree.configure(yscrollcommand=crs_y.set, xscrollcommand=crs_x.set)
    crs_y.pack(side="right", fill="y")
    crs_x.pack(side="bottom", fill="x")
    c_rule_tree.pack(side="left", fill="both", expand=True)

    comp_cache = {"hits": {}, "refs": {}, "actions": {}, "shown_rows": []}

    comp_active_pair = {"pair": None}
    comp_search_var = tk.StringVar(value="")

    def _populate_comp_rules(filter_pair="KEEP"):
        if filter_pair != "KEEP":
            comp_active_pair["pair"] = filter_pair
        fp = comp_active_pair["pair"]
        for item in c_rule_tree.get_children():
            c_rule_tree.delete(item)
        comp_cache["shown_rows"].clear()
        c = last_ctx_holder["ctx"]
        if c is None:
            return
        if fp is not None:
            rules_src = comp_cache["hits"].get(fp, [])
            base_lbl = "Impacted Rules — %s %s" % (fp[0], fp[1])
        else:
            rules_src = [r for r in c.rules if comp_cache["refs"].get(r.uid)]
            base_lbl = "All Impacted Rules"
        q_comp = comp_search_var.get().strip().lower()
        shown_cnt = 0
        for r in rules_src:
            v = c.verdicts[r.uid]
            rec = smax_record(c.smax, r, c.cfg)
            exp_val = (rec.get("expiry") or "Permanent") if rec is not None else ""
            exp_st = expiry_status(exp_val, c.report_date)
            if isinstance(exp_val, (datetime.date, datetime.datetime)):
                exp_val = exp_val.strftime("%d-%b-%Y")
            if exp_st in ("EXPIRED",) or exp_st.startswith("EXPIRING SOON"):
                exp_val = "%s [%s]" % (exp_val, exp_st)
            row_v = (
                r.tab, r.name, ", ".join("RFC" + n for n in r.chain),
                r.src.summary(3) if r.src else "", r.dst.summary(3) if r.dst else "",
                r.ports.fmt() or ", ".join(r.svc_tokens), v.status, ", ".join(v.risky_ports),
                str(exp_val), c.owners[r.uid][0], comp_cache["refs"].get(r.uid, ""),
                comp_cache["actions"].get(r.uid, ""),
            )
            if q_comp and not any(q_comp in str(x).lower() for x in row_v):
                continue
            shown_cnt += 1
            comp_cache["shown_rows"].append(row_v)
            c_rule_tree.insert("", "end", values=row_v, tags=(v.status,))
        cr_hdr_var.set("%s (%d rule(s))" % (base_lbl, shown_cnt))

    def on_comp_control_select(event=None):
        sel = c_tree.selection()
        if not sel:
            return
        vals = c_tree.item(sel[0], "values")
        if vals:
            _populate_comp_rules((vals[0], vals[1]))

    c_tree.bind("<<TreeviewSelect>>", on_comp_control_select)

    def export_selected_ctrl_xlsx():
        if not comp_cache["shown_rows"]:
            messagebox.showwarning("No Rules", "No impacted rules currently displayed.")
            return
        out_p = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel Workbook", "*.xlsx")],
            initialfile="Compliance_Impacted_Rules.xlsx",
        )
        if not out_p:
            return
        bk = Book()
        ws = bk.sheet("Impacted Rules")
        title_block(ws, "DXC Technology — Compliance Impacted Rules", [cr_hdr_var.get()])
        table(
            ws, 4, list(cr_cols), [list(x) for x in comp_cache["shown_rows"]],
            [12, 22, 16, 26, 26, 20, 12, 14, 14, 22, 28, 38],
            status_cols=(cr_idx["PIR ISSUE"] + 1,), center_cols=(cr_idx["PIR ISSUE"] + 1,),
        )
        ws.fit = True
        bk.save(out_p)
        messagebox.showinfo("Exported", "Saved %d rule(s) to:\n%s" % (len(comp_cache["shown_rows"]), out_p))

    ttk.Button(cr_bar, text="Export View (.xlsx)", command=export_selected_ctrl_xlsx).pack(side="right", padx=2)
    ttk.Button(cr_bar, text="Show All Impacted", style="Sec.TButton", command=lambda: _populate_comp_rules(None)).pack(
        side="right", padx=4
    )
    comp_search_ent = ttk.Entry(cr_bar, textvariable=comp_search_var, width=20)
    comp_search_ent.pack(side="right", padx=(2, 6))
    tk.Label(cr_bar, text="Filter:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="right")
    comp_search_var.trace_add("write", lambda *_: _populate_comp_rules("KEEP"))

    def inspect_comp_rule(event=None):
        sel = c_rule_tree.selection()
        if not sel:
            return
        vals = c_rule_tree.item(sel[0], "values")
        if not vals:
            return
        pop = tk.Toplevel(root)
        pop.title("Compliance Rule Inspector — %s" % vals[cr_idx["Rule Name"]])
        pop.geometry("700x480")
        pop.configure(bg="#F4F6FB")
        tk.Frame(pop, bg="#0B1220", height=44).pack(fill="x")
        tk.Label(
            pop, text="Compliance Finding (%s)" % vals[cr_idx["Tab"]],
            bg="#0B1220", fg="#FFFFFF", font=("Segoe UI", 10, "bold"),
        ).place(x=14, y=11)
        tk.Frame(pop, bg="#FF7A45", height=3).pack(fill="x")
        box = tk.Text(pop, wrap="word", font=("Consolas", 10), bg="#FFFFFF", fg="#0B1220", padx=14, pady=12)
        box.pack(fill="both", expand=True, padx=12, pady=12)
        for cname, cval in zip(cr_cols, vals):
            box.insert("end", "%-18s: %s\n\n" % (cname, cval))
        box.configure(state="disabled")

    cr_menu = tk.Menu(root, tearoff=0)

    def _copy_comp_sel(mode):
        sel = c_rule_tree.selection()
        if not sel:
            return
        vals = c_rule_tree.item(sel[0], "values")
        if not vals:
            return
        if mode == "name":
            txt = str(vals[cr_idx["Rule Name"]])
        elif mode == "rfc":
            txt = str(vals[cr_idx["RFC Match"]])
        elif mode == "src":
            txt = str(vals[cr_idx["Source"]])
        elif mode == "dst":
            txt = str(vals[cr_idx["Destination"]])
        elif mode == "svc":
            txt = str(vals[cr_idx["Service"]])
        elif mode == "flow":
            txt = "%s -> %s (%s)" % (vals[cr_idx["Source"]], vals[cr_idx["Destination"]], vals[cr_idx["Service"]])
        elif mode == "jump":
            flt_status.set("All")
            flt_field.set("Rule Name")
            flt_search.set(str(vals[cr_idx["Rule Name"]]))
            populate_results()
            select_page("results")
            return
        else:
            txt = "\n".join("%s: %s" % (c, v) for c, v in zip(cr_cols, vals) if str(v).strip())
        root.clipboard_clear()
        root.clipboard_append(txt)

    cr_menu.add_command(label="Inspect Rule & Action", command=inspect_comp_rule)
    cr_menu.add_command(label="Open in Audit Results", command=lambda: _copy_comp_sel("jump"))
    cr_menu.add_separator()
    cr_menu.add_command(label="Copy Rule Name", command=lambda: _copy_comp_sel("name"))
    cr_menu.add_command(label="Copy RFC Number", command=lambda: _copy_comp_sel("rfc"))
    cr_menu.add_command(label="Copy Source", command=lambda: _copy_comp_sel("src"))
    cr_menu.add_command(label="Copy Destination", command=lambda: _copy_comp_sel("dst"))
    cr_menu.add_command(label="Copy Service", command=lambda: _copy_comp_sel("svc"))
    cr_menu.add_command(label="Copy Source -> Dest (Service)", command=lambda: _copy_comp_sel("flow"))
    cr_menu.add_separator()
    cr_menu.add_command(label="Copy Full Compliance Finding", command=lambda: _copy_comp_sel("full"))

    def show_cr_menu(event):
        iid = c_rule_tree.identify_row(event.y)
        if iid:
            c_rule_tree.selection_set(iid)
            cr_menu.tk_popup(event.x_root, event.y_root)

    c_rule_tree.bind("<Double-1>", inspect_comp_rule)
    c_rule_tree.bind("<Button-3>", show_cr_menu)
    c_rule_tree.bind("<Button-2>", show_cr_menu)

    def refresh_compliance(*_):
        for item in c_tree.get_children():
            c_tree.delete(item)
        c = last_ctx_holder["ctx"]
        if c is None:
            return
        sc_rows, rule_refs = compliance_evaluate(c, v_comp_fw.get())
        hits_map, act_map = compliance_hits_map(c, v_comp_fw.get())
        comp_cache["hits"] = hits_map
        comp_cache["refs"] = rule_refs
        comp_cache["actions"] = act_map
        for row in sc_rows:
            c_tree.insert("", "end", values=row, tags=(row[5],))
        tot_c = len(sc_rows)
        pass_c = sum(1 for r in sc_rows if r[5] == "PASS")
        fail_c = sum(1 for r in sc_rows if r[5] == "FAIL")
        c_kpi_vars["total"].set(str(tot_c))
        c_kpi_vars["pass"].set(str(pass_c))
        c_kpi_vars["fail"].set(str(fail_c))
        c_kpi_vars["score"].set(("%d%%" % int(round(100.0 * pass_c / tot_c))) if tot_c else "—")
        _populate_comp_rules(None)

    comp_fw_cb.bind("<<ComboboxSelected>>", refresh_compliance)

    # =========================================================================
    # PAGE 3: MASTER CONSOLIDATOR
    # =========================================================================
    p_mas = pages["master"]
    m_card, m_in = make_card(p_mas, "Multi-Day Master Consolidation (30 / 60 / 90 Days)")
    m_card.pack(fill="x", pady=(0, 10))
    m_in.columnconfigure(1, weight=1)
    v_min = tk.StringVar(value=state.get("master_in", ""))
    v_mout = tk.StringVar(value=state.get("master_out", os.path.join(tool_dir(), "master_output")))
    v_mfmt = tk.StringVar(value="both")
    v_mbadge = tk.StringVar(value="○ Select folder")

    def refresh_mbadge(*_):
        p_in = v_min.get().strip()
        if p_in and os.path.isdir(p_in):
            cnt = sum(
                1 for fn in os.listdir(p_in)
                if fn.lower().endswith((".xlsx", ".xlsm")) and not fn.startswith("~$") and not fn.startswith("Master_")
            )
            v_mbadge.set("● %d workbook(s) ready" % cnt)
        elif p_in:
            v_mbadge.set("✕ Folder not found")
        else:
            v_mbadge.set("○ Select folder")

    v_min.trace_add("write", refresh_mbadge)

    def pick_mdir(tv):
        d = filedialog.askdirectory(initialdir=tv.get() or tool_dir())
        if d:
            tv.set(d)

    tk.Label(m_in, text="Daily Consolidated Folder", bg="#FFFFFF").grid(row=0, column=0, sticky="w", pady=4)
    ttk.Entry(m_in, textvariable=v_min).grid(row=0, column=1, sticky="ew", padx=8, pady=4)
    ttk.Button(m_in, text="Browse", width=9, command=lambda: pick_mdir(v_min)).grid(row=0, column=2, padx=4)
    tk.Label(m_in, textvariable=v_mbadge, width=22, bg="#FFFFFF", fg="#2563EB", font=("Segoe UI", 8, "bold")).grid(row=0, column=3, sticky="w", padx=6)

    tk.Label(m_in, text="Master Output Folder", bg="#FFFFFF").grid(row=1, column=0, sticky="w", pady=4)
    ttk.Entry(m_in, textvariable=v_mout).grid(row=1, column=1, sticky="ew", padx=8, pady=4)
    ttk.Button(m_in, text="Browse", width=9, command=lambda: pick_mdir(v_mout)).grid(row=1, column=2, padx=4)

    tk.Label(m_in, text="Export Format", bg="#FFFFFF", font=("Segoe UI", 9, "bold")).grid(row=2, column=0, sticky="w", pady=6)
    fmt_box = tk.Frame(m_in, bg="#FFFFFF")
    fmt_box.grid(row=2, column=1, columnspan=3, sticky="w", padx=8, pady=6)
    ttk.Radiobutton(fmt_box, text="Both Formats (Multi-Tab .xlsx + Flat .xlsx/.csv)", variable=v_mfmt, value="both").pack(side="left", padx=(0, 14))
    ttk.Radiobutton(fmt_box, text="Format 1: Multi-Tab Master (.xlsx)", variable=v_mfmt, value="multitab").pack(side="left", padx=(0, 14))
    ttk.Radiobutton(fmt_box, text="Format 2: Single-Sheet Flat (.xlsx + .csv)", variable=v_mfmt, value="flat").pack(side="left")

    m_log_card, m_log_in = make_card(p_mas, "Consolidation Log")
    m_log_card.pack(fill="both", expand=True)
    m_log = tk.Text(
        m_log_in, height=14, wrap="word", state="disabled", font=("Consolas", 9),
        bg="#0B1220", fg="#E2E8F0", relief="flat", padx=8, pady=6
    )

    def _finish_master_merge(stats, outs):
        m_merge_btn.configure(state="normal")
        cached_results.clear()
        for rec in stats["records"]:
            ct_str = clean(rec.get("change time", "")).strip()
            r_dt = parse_time(rec.get("change time"))
            pir_v = clean(rec.get("pir issue", "")).strip() or "REVIEW"
            rsk_v = clean(rec.get("risky ports", "")).strip()
            cached_results.append(
                (
                    (
                        clean(rec.get("firewall tab", "")),
                        clean(rec.get("name", "")),
                        clean(rec.get("rfc sheet used", "")),
                        r_dt.strftime("%Y-%m-%d %H:%M") if r_dt else ct_str,
                        clean(rec.get("source", ""))[:80],
                        clean(rec.get("destination", ""))[:80],
                        clean(rec.get("service", "") or rec.get("services & applications", ""))[:60],
                        pir_v,
                        clean(rec.get("pir root cause", "") or rec.get("root cause", "")),
                        rsk_v,
                        clean(rec.get("expiry", "")),
                        clean(rec.get("asset owner", "")),
                        clean(rec.get("pir detail", "")),
                    ),
                    pir_v,
                    r_dt,
                    {
                        "disabled": "disabled" in clean(rec.get("enable", "") or rec.get("status", "")).lower(),
                        "no_desc": not clean(rec.get("description", "") or rec.get("comments", "")).strip(),
                        "deny": any(clean(rec.get("action", "")).strip().lower().startswith(w) for w in DENY_WORDS),
                        "change_type": clean(rec.get("change type", "")).strip().lower(),
                    },
                )
            )
        avail_dates = sorted(set(x[2].strftime("%Y-%m-%d") for x in cached_results if x[2] is not None))
        from_date_cb.configure(values=avail_dates)
        to_date_cb.configure(values=avail_dates)
        populate_results()
        m_log.configure(state="normal")
        m_log.insert(
            "end",
            "Merged %d file(s), %d tab(s), %d total rules (skipped %d duplicates).\nLoaded all %d rules into Audit Results.\n\nOutputs:\n%s\n"
            % (stats["files_read"], stats["tabs"], stats["total_rules"], stats.get("dups_skipped", 0), stats["total_rules"], "\n".join(outs)),
        )
        m_log.configure(state="disabled")
        messagebox.showinfo(
            "Master Consolidation Complete",
            "Merged %d file(s) (%d total rules) and loaded into Audit Results.\n\n%s"
            % (stats["files_read"], stats["total_rules"], "\n".join(outs)),
        )

    def run_master_merge():
        in_d, out_d = v_min.get().strip(), v_mout.get().strip()
        if not in_d or not out_d:
            messagebox.showwarning("Missing Folder", "Select both input and output folders.")
            return
        m_log.configure(state="normal")
        m_log.delete("1.0", "end")
        m_log.insert("end", "Merging consolidated sheets in background from: %s\n" % in_d)
        m_log.configure(state="disabled")
        m_merge_btn.configure(state="disabled")

        def _bg_merge():
            try:
                stats, outs = merge_consolidated_folder(in_d, out_d, fmt=v_mfmt.get())
                q.put(("merge_done", (stats, outs)))
            except Exception as ex:
                q.put(("merge_err", str(ex)))

        threading.Thread(target=_bg_merge, daemon=True).start()

    m_btns = tk.Frame(m_in, bg="#FFFFFF")
    m_btns.grid(row=3, column=0, columnspan=4, sticky="w", pady=(8, 2))
    m_merge_btn = ttk.Button(m_btns, text="▶  Consolidate & Load into Audit Results", style="DXC.TButton", command=run_master_merge)
    m_merge_btn.pack(side="left", padx=(0, 8))
    ttk.Button(m_btns, text="Open Master Output Folder", command=lambda: _open_path(v_mout.get().strip())).pack(side="left")
    m_log.pack(fill="both", expand=True)
    refresh_mbadge()

    # =========================================================================
    # PAGE 3B: IP DECOMMISSION & RULEBASE SCANNER
    # =========================================================================
    p_dec = pages["decom"]
    d_top_card, d_top_in = make_card(p_dec, "Bulk Server IP Decommission Scanner (AlgoSec All-Firewall Rulebases)", compact=True)
    d_top_card.pack(fill="x", pady=(0, 6))
    d_top_in.columnconfigure(1, weight=1)

    v_dec_dir = tk.StringVar(value=state.get("decom_dir", ""))
    v_dec_badge = tk.StringVar(value="○ Select rulebase folder")

    def refresh_dec_badge(*_):
        dp = v_dec_dir.get().strip()
        if dp and os.path.isdir(dp):
            cnt = sum(1 for fn in os.listdir(dp) if not fn.startswith("~$") and fn.lower().endswith((".xlsx", ".xlsm", ".csv")))
            v_dec_badge.set("● %d file(s) ready" % cnt)
        elif dp:
            v_dec_badge.set("✕ Folder not found")
        else:
            v_dec_badge.set("○ Select folder")

    v_dec_dir.trace_add("write", refresh_dec_badge)

    def pick_dec_dir():
        d = filedialog.askdirectory(initialdir=v_dec_dir.get() or tool_dir())
        if d:
            v_dec_dir.set(d)

    tk.Label(d_top_in, text="AlgoSec Rulebase Folder:", bg="#FFFFFF", font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=3)
    ttk.Entry(d_top_in, textvariable=v_dec_dir).grid(row=0, column=1, sticky="ew", padx=6, pady=3)
    ttk.Button(d_top_in, text="Browse", width=9, command=pick_dec_dir).grid(row=0, column=2, padx=4, pady=3)
    tk.Label(d_top_in, textvariable=v_dec_badge, width=20, bg="#FFFFFF", fg="#2563EB", font=("Segoe UI", 8, "bold")).grid(row=0, column=3, sticky="w")

    tk.Label(d_top_in, text="Decommission IPs / CIDRs:", bg="#FFFFFF", font=("Segoe UI", 9, "bold")).grid(row=1, column=0, sticky="nw", pady=3)
    dec_ip_box = tk.Text(d_top_in, height=4, wrap="word", font=("Consolas", 9), bg="#F8FAFC", fg="#0B1220", relief="solid", bd=1)
    dec_ip_box.grid(row=1, column=1, sticky="ew", padx=6, pady=3)

    def load_dec_ips_file():
        fp = filedialog.askopenfilename(filetypes=[("Text / CSV / Excel", "*.txt *.csv *.xlsx *.xlsm")])
        if not fp:
            return
        try:
            targets, _ = parse_decom_ip_input(fp)
            dec_ip_box.delete("1.0", "end")
            dec_ip_box.insert("1.0", "\n".join(lbl for lbl, _ in targets))
        except Exception as ex:
            messagebox.showerror("Load IPs Failed", str(ex))

    d_ip_btns = tk.Frame(d_top_in, bg="#FFFFFF")
    d_ip_btns.grid(row=1, column=2, columnspan=2, sticky="nw", padx=4, pady=3)
    ttk.Button(d_ip_btns, text="Load IP File...", command=load_dec_ips_file).pack(fill="x", pady=(0, 4))

    dec_holder = {"res": None}
    d_kpi_strip = tk.Frame(p_dec, bg="#F4F6FB")
    d_kpi_strip.pack(fill="x", pady=(0, 6))
    d_kpi_vars = {}
    for idx, (dk, dt, da, db) in enumerate([
        ("ips", "TARGET IPs", "#2563EB", "#EFF6FF"),
        ("scanned", "RULES SCANNED", "#0F2547", "#F8FAFC"),
        ("matched", "MATCHED RULES", "#D97706", "#FFFBEB"),
        ("delete", "DELETE ENTIRE RULE", "#DC2626", "#FEF2F2"),
        ("edit", "EDIT RULE (REMOVE IP)", "#FF7A45", "#FFF7ED"),
    ]):
        d_kpi_strip.columnconfigure(idx, weight=1)
        dc = tk.Frame(d_kpi_strip, bg="#FFFFFF", highlightbackground="#D5E2F4", highlightthickness=1)
        dc.grid(row=0, column=idx, sticky="ew", padx=(0 if idx == 0 else 4, 0 if idx == 4 else 4))
        tk.Frame(dc, bg=da, height=3).pack(fill="x")
        db_f = tk.Frame(dc, bg=db, padx=8, pady=4)
        db_f.pack(fill="both", expand=True)
        d_kpi_vars[dk] = tk.StringVar(value="—")
        tk.Label(db_f, text=dt, bg=db, fg="#475569", font=("Segoe UI", 8, "bold")).pack(anchor="w")
        tk.Label(db_f, textvariable=d_kpi_vars[dk], bg=db, fg=da, font=("Segoe UI", 15, "bold")).pack(anchor="w")

    d_res_card, d_res_in = make_card(p_dec, title=None, compact=True)
    d_res_card.pack(fill="both", expand=True)
    d_flt_bar = tk.Frame(d_res_in, bg="#FFFFFF")
    d_flt_bar.pack(fill="x", pady=(0, 4))
    v_dec_side = tk.StringVar(value="All")
    v_dec_act = tk.StringVar(value="All")
    v_dec_q = tk.StringVar(value="")
    tk.Label(d_flt_bar, text="Side:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="left")
    ttk.Combobox(d_flt_bar, textvariable=v_dec_side, values=["All", "Source", "Destination", "Both"], state="readonly", width=12).pack(side="left", padx=(3, 8))
    tk.Label(d_flt_bar, text="RFC Action:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="left")
    ttk.Combobox(d_flt_bar, textvariable=v_dec_act, values=["All", "DELETE ENTIRE RULE", "EDIT RULE (Remove IP)"], state="readonly", width=22).pack(side="left", padx=(3, 8))
    tk.Label(d_flt_bar, text="Search:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="left")
    ttk.Entry(d_flt_bar, textvariable=v_dec_q, width=20).pack(side="left", padx=3)

    d_cols = ("Firewall Tab", "Rule No.", "Rule Name", "Matched IP(s)", "Match Side", "RFC Action", "Remaining Source", "Remaining Dest", "Service", "Action", "File")
    d_wrap = tk.Frame(d_res_in, bg="#FFFFFF")
    d_wrap.pack(fill="both", expand=True)
    d_tree = ttk.Treeview(d_wrap, columns=d_cols, show="headings")
    for c, w in zip(d_cols, (95, 65, 150, 140, 85, 160, 160, 160, 110, 70, 170)):
        d_tree.column(c, width=w, anchor="w")
    make_sortable(d_tree, d_cols)
    d_tree.tag_configure("DELETE", background="#FEE2E2")
    d_tree.tag_configure("EDIT", background="#FEF3C7")
    ds_y = ttk.Scrollbar(d_wrap, orient="vertical", command=d_tree.yview)
    ds_x = ttk.Scrollbar(d_wrap, orient="horizontal", command=d_tree.xview)
    d_tree.configure(yscrollcommand=ds_y.set, xscrollcommand=ds_x.set)
    ds_y.pack(side="right", fill="y")
    ds_x.pack(side="bottom", fill="x")
    d_tree.pack(side="left", fill="both", expand=True)

    def populate_decom(*_):
        for it in d_tree.get_children():
            d_tree.delete(it)
        res = dec_holder["res"]
        if not res:
            return
        side_f, act_f, q_f = v_dec_side.get(), v_dec_act.get(), v_dec_q.get().strip().lower()
        for m in res["matches"]:
            if side_f != "All" and m["match_side"] != side_f:
                continue
            if act_f != "All" and m["rfc_action"] != act_f:
                continue
            row_v = (
                m["tab"], m["rule_no"], m["rule_name"], m["matched_ips"],
                m["match_side"], m["rfc_action"], m["rem_src"], m["rem_dst"],
                m["service"], m["action"], m["file"],
            )
            if q_f and not any(q_f in str(x).lower() for x in row_v):
                continue
            d_tree.insert("", "end", values=row_v, tags=("DELETE" if m["rfc_action"].startswith("DELETE") else "EDIT",))

    for _dv in (v_dec_side, v_dec_act, v_dec_q):
        _dv.trace_add("write", populate_decom)

    def run_decom_scan():
        dp = v_dec_dir.get().strip()
        ip_txt = dec_ip_box.get("1.0", "end").strip()
        if not dp or not os.path.isdir(dp):
            messagebox.showwarning("Missing Folder", "Select the AlgoSec Rulebase Folder.")
            return
        if not ip_txt:
            messagebox.showwarning("Missing IPs", "Paste or load at least one Server IP / CIDR to decommission.")
            return
        try:
            res = scan_decommission_ips([dp], ip_txt, load_config())
        except AuditError as e:
            messagebox.showerror("Decommission Scan Error", str(e))
            return
        dec_holder["res"] = res
        d_exp_btn.configure(state="normal")
        del_n = sum(1 for m in res["matches"] if m["rfc_action"].startswith("DELETE"))
        d_kpi_vars["ips"].set(str(len(res["targets"])))
        d_kpi_vars["scanned"].set(str(res["total_rules"]))
        d_kpi_vars["matched"].set(str(len(res["matches"])))
        d_kpi_vars["delete"].set(str(del_n))
        d_kpi_vars["edit"].set(str(len(res["matches"]) - del_n))
        populate_decom()
        messagebox.showinfo(
            "Scan Complete",
            "Scanned %d file(s) (%d rules).\nMatched %d rule(s): %d Delete Entire Rule, %d Edit Rule."
            % (res["files_scanned"], res["total_rules"], len(res["matches"]), del_n, len(res["matches"]) - del_n),
        )

    def export_decom_ui():
        res = dec_holder["res"]
        if not res:
            return
        out_p = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel Workbook", "*.xlsx")],
            initialfile="RFC_Decommission_Impact_%s.xlsx" % datetime.date.today().strftime("%d-%m-%Y"),
        )
        if not out_p:
            return
        export_decom_xlsx(res, out_p)
        _open_path(out_p)
        messagebox.showinfo("Exported", "RFC Decommission workbook saved to:\n%s" % out_p)

    d_btn_row = tk.Frame(d_top_in, bg="#FFFFFF")
    d_btn_row.grid(row=2, column=0, columnspan=4, sticky="w", pady=(6, 2))
    ttk.Button(d_btn_row, text="▶  Scan All Firewalls", style="DXC.TButton", command=run_decom_scan).pack(side="left", padx=(0, 8))
    d_exp_btn = ttk.Button(d_btn_row, text="Export RFC Decommission (.xlsx)", style="Sec.TButton", state="disabled", command=export_decom_ui)
    d_exp_btn.pack(side="left")
    refresh_dec_badge()

    # =========================================================================
    # PAGE 3C: FIREWALL RULE OPTIMISER
    # =========================================================================
    p_opt = pages["opt"]
    o_top_card, o_top_in = make_card(p_opt, "Firewall Rule Optimization (Shadowed, Duplicate, Mergeable & Unused)", compact=True)
    o_top_card.pack(fill="x", pady=(0, 6))
    o_top_in.columnconfigure(1, weight=1)

    v_opt_dir = tk.StringVar(value=state.get("decom_dir", ""))

    def pick_opt_dir():
        d = filedialog.askdirectory(initialdir=v_opt_dir.get() or v_dec_dir.get() or tool_dir())
        if d:
            v_opt_dir.set(d)

    tk.Label(o_top_in, text="AlgoSec Rulebase Folder:", bg="#FFFFFF", font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=3)
    ttk.Entry(o_top_in, textvariable=v_opt_dir).grid(row=0, column=1, sticky="ew", padx=6, pady=3)
    ttk.Button(o_top_in, text="Browse", width=9, command=pick_opt_dir).grid(row=0, column=2, padx=4, pady=3)

    opt_holder = {"res": None}
    o_kpi_strip = tk.Frame(p_opt, bg="#F4F6FB")
    o_kpi_strip.pack(fill="x", pady=(0, 6))
    o_kpi_vars = {}
    for idx, (ok_k, ok_t, ok_a, ok_b) in enumerate([
        ("total", "TOTAL RULES", "#0F2547", "#F8FAFC"),
        ("shadow", "SHADOWED / DUP", "#DC2626", "#FEF2F2"),
        ("merge", "MERGEABLE PAIRS", "#D97706", "#FFFBEB"),
        ("clean", "DISABLED / 0-HIT", "#2563EB", "#EFF6FF"),
    ]):
        o_kpi_strip.columnconfigure(idx, weight=1)
        oc = tk.Frame(o_kpi_strip, bg="#FFFFFF", highlightbackground="#D5E2F4", highlightthickness=1)
        oc.grid(row=0, column=idx, sticky="ew", padx=(0 if idx == 0 else 4, 0 if idx == 3 else 4))
        tk.Frame(oc, bg=ok_a, height=3).pack(fill="x")
        ob_f = tk.Frame(oc, bg=ok_b, padx=8, pady=4)
        ob_f.pack(fill="both", expand=True)
        o_kpi_vars[ok_k] = tk.StringVar(value="—")
        tk.Label(ob_f, text=ok_t, bg=ok_b, fg="#475569", font=("Segoe UI", 8, "bold")).pack(anchor="w")
        tk.Label(ob_f, textvariable=o_kpi_vars[ok_k], bg=ok_b, fg=ok_a, font=("Segoe UI", 15, "bold")).pack(anchor="w")

    o_res_card, o_res_in = make_card(p_opt, "Optimization Findings", compact=True)
    o_res_card.pack(fill="both", expand=True)
    o_cols = ("Category", "Firewall Tab", "Finding Type", "Rule(s)", "Details", "Recommendation")
    o_wrap = tk.Frame(o_res_in, bg="#FFFFFF")
    o_wrap.pack(fill="both", expand=True)
    o_tree = ttk.Treeview(o_wrap, columns=o_cols, show="headings")
    for c, w in zip(o_cols, (105, 95, 190, 200, 260, 240)):
        o_tree.column(c, width=w, anchor="w")
    make_sortable(o_tree, o_cols)
    o_tree.tag_configure("SHADOW", background="#FEE2E2")
    o_tree.tag_configure("MERGE", background="#FEF3C7")
    o_tree.tag_configure("CLEAN", background="#EFF6FF")
    os_y = ttk.Scrollbar(o_wrap, orient="vertical", command=o_tree.yview)
    os_x = ttk.Scrollbar(o_wrap, orient="horizontal", command=o_tree.xview)
    o_tree.configure(yscrollcommand=os_y.set, xscrollcommand=os_x.set)
    os_y.pack(side="right", fill="y")
    os_x.pack(side="bottom", fill="x")
    o_tree.pack(side="left", fill="both", expand=True)

    def run_opt_scan():
        dp = v_opt_dir.get().strip() or v_dec_dir.get().strip()
        if not dp or not os.path.isdir(dp):
            messagebox.showwarning("Missing Folder", "Select the AlgoSec Rulebase Folder.")
            return
        v_opt_dir.set(dp)
        try:
            res = scan_rule_optimization([dp], load_config())
        except AuditError as e:
            messagebox.showerror("Optimization Error", str(e))
            return
        opt_holder["res"] = res
        o_exp_btn.configure(state="normal")
        o_kpi_vars["total"].set(str(res["total_rules"]))
        o_kpi_vars["shadow"].set(str(len(res["shadowed"])))
        o_kpi_vars["merge"].set(str(len(res["mergeable"])))
        o_kpi_vars["clean"].set(str(len(res["cleanup"])))
        for it in o_tree.get_children():
            o_tree.delete(it)
        for x in res["shadowed"]:
            o_tree.insert("", "end", values=("Shadowed", x["tab"], x["kind"], "%s (by %s)" % (x["shadowed_name"], x["by_name"]), "%s -> %s (%s)" % (x["src"], x["dst"], x["service"]), x["recommendation"]), tags=("SHADOW",))
        for x in res["mergeable"]:
            o_tree.insert("", "end", values=("Mergeable", x["tab"], x["merge_type"], "%s + %s" % (x["rule_a"], x["rule_b"]), "%s -> %s (%s)" % (x["combined_src"], x["combined_dst"], x["combined_svc"]), x["recommendation"]), tags=("MERGE",))
        for x in res["cleanup"]:
            o_tree.insert("", "end", values=("Cleanup", x["tab"], x["issue"], x["rule_name"], "%s -> %s (%s)" % (x["src"], x["dst"], x["service"]), x["recommendation"]), tags=("CLEAN",))
        messagebox.showinfo(
            "Optimization Complete",
            "Scanned %d rule(s):\nShadowed/Duplicate: %d\nMergeable Pairs: %d\nDisabled/0-Hit: %d"
            % (res["total_rules"], len(res["shadowed"]), len(res["mergeable"]), len(res["cleanup"])),
        )

    def export_opt_ui():
        res = opt_holder["res"]
        if not res:
            return
        out_p = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel Workbook", "*.xlsx")],
            initialfile="Firewall_Rule_Optimization_%s.xlsx" % datetime.date.today().strftime("%d-%m-%Y"),
        )
        if not out_p:
            return
        export_optimization_xlsx(res, out_p)
        _open_path(out_p)
        messagebox.showinfo("Exported", "Optimization workbook saved to:\n%s" % out_p)

    o_btn_row = tk.Frame(o_top_in, bg="#FFFFFF")
    o_btn_row.grid(row=1, column=0, columnspan=3, sticky="w", pady=(6, 2))
    ttk.Button(o_btn_row, text="▶  Analyze Rulebase Optimization", style="DXC.TButton", command=run_opt_scan).pack(side="left", padx=(0, 8))
    o_exp_btn = ttk.Button(o_btn_row, text="Export Optimization (.xlsx)", style="Sec.TButton", state="disabled", command=export_opt_ui)
    o_exp_btn.pack(side="left")

    # =========================================================================
    # PAGE 4: JOB LOG
    # =========================================================================
    p_jobs = pages["jobs"]
    j_card, j_in = make_card(p_jobs, "Audit Execution History")
    j_card.pack(fill="both", expand=True)
    job_bar = tk.Frame(j_in, bg="#FFFFFF")
    job_bar.pack(fill="x", pady=(0, 8))
    job_cols = ("Timestamp", "Operator", "Report Date", "AlgoSec", "RFCs", "Rules", "PIR YES", "Status")
    job_tree = ttk.Treeview(j_in, columns=job_cols, show="headings")
    for c, w in zip(job_cols, (150, 120, 95, 70, 65, 65, 70, 150)):
        job_tree.column(c, width=w, anchor="center" if w < 110 else "w")
    make_sortable(job_tree, job_cols)
    job_tree.tag_configure("ATTENTION REQUIRED", background="#FEE2E2")
    job_tree.tag_configure("PASS", background="#DCFCE7")
    job_tree.tag_configure("INCOMPLETE", background="#FEF3C7")

    def refresh_jobs():
        for item in job_tree.get_children():
            job_tree.delete(item)
        for j in load_job_log():
            st_val = j.get("status", "")
            job_tree.insert(
                "", "end",
                values=(
                    j.get("timestamp", ""), j.get("operator", ""), j.get("report_date", ""),
                    j.get("algosec_files", 0), j.get("rfc_sheets", 0), j.get("rules", 0),
                    j.get("pir_yes", 0), st_val,
                ),
                tags=(st_val,),
            )

    def open_backup_folder():
        bdir = os.path.join(last_outputs["folder"] or var["out"].get().strip() or os.path.join(tool_dir(), "output"), "audit_backups")
        os.makedirs(bdir, exist_ok=True)
        _open_path(bdir)

    ttk.Button(job_bar, text="Refresh Job Log", style="Sec.TButton", command=refresh_jobs).pack(side="left", padx=(0, 6))
    ttk.Button(job_bar, text="Open Backup Folder", command=open_backup_folder).pack(side="left")

    def search_sqlite_ui():
        sw = tk.Toplevel(root)
        sw.title("SQLite Audit History Search (fwaudit_history.db)")
        sw.geometry("920x480")
        sf = tk.Frame(sw, bg="#FFFFFF", padx=10, pady=8)
        sf.pack(fill="x")
        tk.Label(sf, text="Search Rule / RFC / Firewall / Owner:", bg="#FFFFFF", font=("Segoe UI", 9, "bold")).pack(side="left")
        sq_v = tk.StringVar()
        ttk.Entry(sf, textvariable=sq_v, width=36).pack(side="left", padx=8)
        scols = ("Run Time", "Firewall", "Rule Name", "RFCs", "Status", "Root Cause", "Risk", "Owner", "App")
        stree = ttk.Treeview(sw, columns=scols, show="headings")
        for sc_c, sc_w in zip(scols, (125, 85, 145, 95, 65, 130, 50, 100, 100)):
            stree.column(sc_c, width=sc_w, anchor="center" if sc_w < 70 else "w")
            stree.heading(sc_c, text=sc_c)
        stree.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        def _do_sq(*_):
            for iid in stree.get_children():
                stree.delete(iid)
            for row in query_sqlite_history(os.path.join(tool_dir(), "fwaudit_history.db"), sq_v.get()):
                stree.insert("", "end", values=row)

        ttk.Button(sf, text="Search", style="DXC.TButton", command=_do_sq).pack(side="left")
        _do_sq()

    ttk.Button(job_bar, text="Search SQLite Rule History", style="DXC.TButton", command=search_sqlite_ui).pack(side="left", padx=(6, 0))
    tk.Label(
        job_bar, text="  Every audit run is recorded here and included on the Excel Executive Dashboard.",
        bg="#FFFFFF", fg="#475569",
    ).pack(side="left")
    js_y = ttk.Scrollbar(j_in, orient="vertical", command=job_tree.yview)
    job_tree.configure(yscrollcommand=js_y.set)
    job_tree.pack(side="left", fill="both", expand=True)
    js_y.pack(side="right", fill="y")

    # =========================================================================
    # PAGE: SYSTEM LOGS & FEATURE AUDIT
    # =========================================================================
    p_logs = pages["logs"]
    lk_grid = tk.Frame(p_logs, bg="#F4F6FB")
    lk_grid.pack(fill="x", pady=(0, 8))
    lk_vars = {}
    for _li, (_lk, _lt, _lc) in enumerate([
        ("total", "Total Logged Events", "#2563EB"),
        ("logins", "Successful Logins", "#16A34A"),
        ("features", "Feature Executions", "#2563EB"),
        ("errors", "Errors / Failed", "#DC2626"),
    ]):
        lk_grid.columnconfigure(_li, weight=1)
        _lc_f = tk.Frame(lk_grid, bg="#FFFFFF", highlightbackground="#D5E2F4", highlightthickness=1)
        _lc_f.grid(row=0, column=_li, sticky="ew", padx=(0 if _li == 0 else 4, 0 if _li == 3 else 4))
        tk.Frame(_lc_f, bg=_lc, height=3).pack(fill="x")
        _lc_b = tk.Frame(_lc_f, bg="#FFFFFF", padx=10, pady=6)
        _lc_b.pack(fill="both", expand=True)
        _lv = tk.StringVar(value="0")
        lk_vars[_lk] = _lv
        tk.Label(_lc_b, textvariable=_lv, bg="#FFFFFF", fg="#0B1220", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        tk.Label(_lc_b, text=_lt, bg="#FFFFFF", fg="#475569", font=("Segoe UI", 8, "bold")).pack(anchor="w")

    sl_card, sl_in = make_card(p_logs, "System Activity, Logins & Error Logs")
    sl_card.pack(fill="both", expand=True)
    sl_bar = tk.Frame(sl_in, bg="#FFFFFF")
    sl_bar.pack(fill="x", pady=(0, 8))
    sl_flt_var = tk.StringVar(value="All")
    sl_q_var = tk.StringVar()
    tk.Label(sl_bar, text="Filter:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="left")
    sl_cb = ttk.Combobox(sl_bar, textvariable=sl_flt_var, state="readonly", width=22,
                         values=("All", "Errors / Failed Only", "Auth & Logins", "Feature Usage", "Config Changes"))
    sl_cb.pack(side="left", padx=(4, 10))
    tk.Label(sl_bar, text="Search:", bg="#FFFFFF", font=("Segoe UI", 8, "bold")).pack(side="left")
    sl_ent = ttk.Entry(sl_bar, textvariable=sl_q_var, width=26)
    sl_ent.pack(side="left", padx=(4, 10))

    sl_cols = ("Timestamp", "User", "Role", "Category", "Feature / Action", "Outcome", "Detail")
    sl_tree = ttk.Treeview(sl_in, columns=sl_cols, show="headings", height=14)
    for sc, sw in zip(sl_cols, (135, 95, 70, 80, 170, 85, 340)):
        sl_tree.column(sc, width=sw, anchor="center" if sw < 90 else "w")
        sl_tree.heading(sc, text=sc)
    make_sortable(sl_tree, sl_cols)
    sl_tree.tag_configure("FAILED", background="#FEE2E2", foreground="#991B1B")
    sl_tree.tag_configure("WARNING", background="#FEF3C7", foreground="#92400E")
    sl_tree.tag_configure("SUCCESS", background="#FFFFFF", foreground="#0F172A")

    def refresh_system_logs(*_):
        for iid in sl_tree.get_children():
            sl_tree.delete(iid)
        rows, st = query_system_logs(sl_flt_var.get(), sl_q_var.get())
        lk_vars["total"].set(str(st["total"]))
        lk_vars["logins"].set(str(st["logins"]))
        lk_vars["features"].set(str(st["features"]))
        lk_vars["errors"].set(str(st["errors"]))
        nav_counts["logs_var"].set("%d err" % st["errors"] if st["errors"] else "")
        for row in rows:
            sl_tree.insert("", "end", values=row, tags=(row[5],))

    def export_syslogs_csv():
        out_dir = last_outputs.get("folder") or var["out"].get().strip() or os.getcwd()
        os.makedirs(out_dir, exist_ok=True)
        cp = os.path.join(out_dir, "PolicyPulse_System_Logs_%s.csv" % datetime.date.today().strftime("%Y%m%d"))
        rows, _ = query_system_logs(sl_flt_var.get(), sl_q_var.get(), limit=5000)
        with open(cp, "w", newline="", encoding="utf-8") as cf:
            w = csv.writer(cf)
            w.writerow(sl_cols)
            for row in rows:
                w.writerow([csv_safe(x) for x in row])
        record_system_event(var["operator"].get(), get_user_role(var["operator"].get()), "Feature", "EXPORT_SYSTEM_LOGS", "SUCCESS", cp)
        _open_path(cp)

    def clear_syslogs_ui():
        if not _require_role(("Admin",), "Clear System Logs"):
            return
        if messagebox.askyesno("Clear System Logs", "Clear all recorded system activity & error logs?"):
            clear_system_logs()
            refresh_system_logs()

    ttk.Button(sl_bar, text="Refresh", style="DXC.TButton", command=refresh_system_logs).pack(side="left", padx=(0, 6))
    ttk.Button(sl_bar, text="Export CSV", style="DXCSecondary.TButton", command=export_syslogs_csv).pack(side="left", padx=(0, 6))
    ttk.Button(sl_bar, text="Clear Logs (Admin)", command=clear_syslogs_ui).pack(side="left")
    sl_cb.bind("<<ComboboxSelected>>", refresh_system_logs)
    sl_q_var.trace_add("write", refresh_system_logs)

    sl_y = ttk.Scrollbar(sl_in, orient="vertical", command=sl_tree.yview)
    sl_tree.configure(yscrollcommand=sl_y.set)
    sl_tree.pack(side="left", fill="both", expand=True)
    sl_y.pack(side="right", fill="y")

    # =========================================================================
    # PAGE 5: SETTINGS & SECURITY
    # =========================================================================
    p_cfg = pages["cfg"]
    cfg_cur = load_config()
    top_cfg_row = tk.Frame(p_cfg, bg="#F4F6FB")
    top_cfg_row.pack(fill="x", pady=(0, 10))
    top_cfg_row.columnconfigure(0, weight=1)
    top_cfg_row.columnconfigure(1, weight=1)

    pol_card, pol_in = make_card(top_cfg_row, "Audit Policy & Firewall Routing")
    pol_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
    pol_in.columnconfigure(1, weight=1)

    v_risky = tk.StringVar(value=", ".join(str(x) for x in cfg_cur["risky_ports"]))
    v_merged = tk.StringVar(value=cfg_cur["policy"]["merged_rule"])
    v_multi_rfc = tk.StringVar(value=cfg_cur["policy"].get("multi_rfc", "last"))
    v_combined = tk.StringVar(value=cfg_cur["policy"].get("combined_row_grouping", "enabled"))
    v_deny = tk.StringVar(value=cfg_cur["policy"]["deny_rules"])
    v_removed = tk.StringVar(value=cfg_cur["policy"].get("removed_rules", "skip"))
    v_edited = tk.StringVar(value=cfg_cur["policy"]["edited_scope"])
    v_multi_fb = tk.StringVar(value=cfg_cur["policy"].get("multi_rfc_fallback", "union"))
    v_deny_dev = tk.StringVar(value=cfg_cur["policy"].get("deny_deviation", "review"))
    v_asm_proto = tk.StringVar(value=cfg_cur["policy"].get("assumed_protocol", "review"))
    v_owner_show = tk.StringVar(value=cfg_cur["asset_owner"]["show"])
    v_req_appr = tk.StringVar(value="on" if (cfg_cur.get("review") or {}).get("require_approval", True) else "off")

    tk.Label(pol_in, text="Risky Ports:", bg="#FFFFFF").grid(row=0, column=0, sticky="w", pady=3)
    ttk.Entry(pol_in, textvariable=v_risky).grid(row=0, column=1, sticky="ew", padx=6, pady=3)
    for ri, (lbl, vv, opts) in enumerate(
        [
            ("Merged-rule policy:", v_merged, ["note", "yes"]),
            ("Multi-RFC policy:", v_multi_rfc, ["last", "union", "first"]),
            ("Multi-RFC fallback:", v_multi_fb, ["union", "review", "off"]),
            ("Combined-row grouping:", v_combined, ["enabled", "strict"]),
            ("Deny/drop rules:", v_deny, ["check", "skip"]),
            ("Deny rule deviation:", v_deny_dev, ["review", "yes"]),
            ("Blank RFC Port Type:", v_asm_proto, ["review", "strict"]),
            ("Removed rules:", v_removed, ["skip", "check"]),
            ("Edited rule scope:", v_edited, ["auto", "full", "added"]),
            ("Asset Owner display:", v_owner_show, ["both", "source", "destination"]),
            ("Override maker-checker:", v_req_appr, ["on", "off"]),
        ],
        1,
    ):
        tk.Label(pol_in, text=lbl, bg="#FFFFFF").grid(row=ri, column=0, sticky="w", pady=3)
        ttk.Combobox(pol_in, textvariable=vv, values=opts, state="readonly", width=18).grid(row=ri, column=1, sticky="w", padx=6, pady=3)

    tk.Label(pol_in, text="Tab Patterns:", bg="#FFFFFF").grid(row=12, column=0, sticky="w", pady=3)
    tab_pat_row = tk.Frame(pol_in, bg="#FFFFFF")
    tab_pat_row.grid(row=12, column=1, sticky="ew", padx=6, pady=3)
    v_tab_sel = tk.StringVar(value=cfg_cur["tabs"][0]["name"] if cfg_cur["tabs"] else "")
    v_tab_pats = tk.StringVar()

    def load_tab_pats(*_):
        tname = v_tab_sel.get()
        cur_t = next((t for t in load_config()["tabs"] if t["name"] == tname), None)
        v_tab_pats.set(", ".join(cur_t["patterns"]) if cur_t else "")

    tab_sel_cb = ttk.Combobox(
        tab_pat_row, textvariable=v_tab_sel, values=[t["name"] for t in cfg_cur["tabs"]], state="readonly", width=14
    )
    tab_sel_cb.pack(side="left", padx=(0, 4))
    ttk.Entry(tab_pat_row, textvariable=v_tab_pats).pack(side="left", fill="x", expand=True)
    tab_sel_cb.bind("<<ComboboxSelected>>", load_tab_pats)
    load_tab_pats()

    def save_tab_pat_ui():
        if not _require_role(("Admin",), "Save Tab Patterns"):
            return
        tname = v_tab_sel.get()
        pats = [x.strip() for x in v_tab_pats.get().split(",") if x.strip()]
        cfg_path = os.path.join(tool_dir(), CONFIG_FILE)
        user_cfg = {}
        if os.path.isfile(cfg_path):
            try:
                with open(cfg_path, "r", encoding="utf-8") as f:
                    user_cfg = json.load(f)
            except (OSError, ValueError):
                user_cfg = {}
        tabs_list = user_cfg.get("tabs") or json.loads(json.dumps(CONFIG["tabs"]))
        for t in tabs_list:
            if t["name"] == tname:
                t["patterns"] = pats
                break
        user_cfg["tabs"] = tabs_list
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(user_cfg, f, indent=2)
        messagebox.showinfo("Saved", "Patterns for %s saved to %s" % (tname, cfg_path))

    def save_cfg_ui():
        if not _require_role(("Admin",), "Save Policy Settings"):
            return
        ports = []
        for tok in v_risky.get().split(","):
            t = tok.strip()
            if not t:
                continue
            if t.upper() == "ANY":
                ports.append("ANY")
            elif t.isdigit() and 0 <= int(t) <= 65535:
                ports.append(int(t))
            else:
                messagebox.showerror("Invalid Port", "Invalid risky port: %r" % t)
                return
        cfg_path = os.path.join(tool_dir(), CONFIG_FILE)
        user_cfg = {}
        if os.path.isfile(cfg_path):
            try:
                with open(cfg_path, "r", encoding="utf-8") as f:
                    user_cfg = json.load(f)
            except (OSError, ValueError):
                user_cfg = {}
        user_cfg["prepared_by"] = var["operator"].get().strip()
        user_cfg["risky_ports"] = ports
        user_cfg["compliance_framework"] = v_cfg_comp.get()
        v_comp_fw.set(v_cfg_comp.get())
        refresh_compliance()
        user_cfg.setdefault("policy", {}).update(
            {
                "merged_rule": v_merged.get(),
                "multi_rfc": v_multi_rfc.get(),
                "multi_rfc_fallback": v_multi_fb.get(),
                "combined_row_grouping": v_combined.get(),
                "deny_rules": v_deny.get(),
                "deny_deviation": v_deny_dev.get(),
                "assumed_protocol": v_asm_proto.get(),
                "removed_rules": v_removed.get(),
                "edited_scope": v_edited.get(),
            }
        )
        user_cfg.setdefault("asset_owner", {})["show"] = v_owner_show.get()
        user_cfg.setdefault("review", {})["require_approval"] = (v_req_appr.get() == "on")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(user_cfg, f, indent=2)
        _refresh_policy_status()
        toast("Settings saved", "Policy applies to the next audit run. Saved to %s" % cfg_path, "ok")

    tk.Label(pol_in, text="Compliance Mode:", bg="#FFFFFF").grid(row=13, column=0, sticky="w", pady=3)
    v_cfg_comp = tk.StringVar(value=cfg_cur.get("compliance_framework", "all"))
    ttk.Combobox(pol_in, textvariable=v_cfg_comp, values=["all", "iso", "pci", "nist", "off"], state="readonly", width=18).grid(
        row=13, column=1, sticky="w", padx=6, pady=3
    )

    pbtns = tk.Frame(pol_in, bg="#FFFFFF")
    pbtns.grid(row=14, column=0, columnspan=2, sticky="w", pady=(8, 2))
    ttk.Button(pbtns, text="Save Policy Settings", style="DXC.TButton", command=save_cfg_ui).pack(side="left", padx=(0, 6))
    ttk.Button(pbtns, text="Save Tab Pattern", command=save_tab_pat_ui).pack(side="left")

    # Right card: Sign-in and users (who did what)
    auth_card, auth_in = make_card(top_cfg_row, "Sign-in and users  •  who did what")
    auth_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
    auth_in.columnconfigure(0, weight=1)

    v_auth_status = tk.StringVar()
    lbl_auth_st = tk.Label(auth_in, textvariable=v_auth_status, bg="#FFFFFF", fg="#15803D", font=("Segoe UI", 9, "bold"), anchor="w")
    lbl_auth_st.pack(fill="x", pady=(0, 6))

    u_tree_wrap = tk.Frame(auth_in, bg="#FFFFFF")
    u_tree_wrap.pack(fill="x", pady=(0, 8))
    u_cols = ("User", "Role", "Created")
    u_tree = ttk.Treeview(u_tree_wrap, columns=u_cols, show="headings", height=5)
    for uc, uw in zip(u_cols, (130, 110, 140)):
        u_tree.column(uc, width=uw, anchor="w")
        u_tree.heading(uc, text=uc)
    u_sy = ttk.Scrollbar(u_tree_wrap, orient="vertical", command=u_tree.yview)
    u_tree.configure(yscrollcommand=u_sy.set)
    u_sy.pack(side="right", fill="y")
    u_tree.pack(side="left", fill="x", expand=True)

    def _sel_auth_user():
        sel = u_tree.selection()
        if not sel:
            return None
        vals = u_tree.item(sel[0], "values")
        return vals[0] if vals else None

    def refresh_user_list():
        for it in u_tree.get_children():
            u_tree.delete(it)
        a = load_auth()
        for uname in sorted(a["users"].keys(), key=str.lower):
            rec = a["users"][uname]
            u_tree.insert("", "end", values=(uname, rec.get("role", "Admin"), rec.get("created") or "—"))
        cur_u = (logged_in_user["name"] or var["operator"].get() or "Operator").strip()
        cur_r = get_user_role(cur_u) if a["users"] else "Admin"
        if a["enabled"]:
            v_auth_status.set("Sign-in is ON - %d user(s). You are %s (%s)." % (len(a["users"]), cur_u, cur_r))
            lbl_auth_st.configure(fg="#15803D")
            btn_on_si.configure(state="disabled")
            btn_off_si.configure(state="normal")
        else:
            v_auth_status.set("Sign-in is OFF - %d user(s) configured." % len(a["users"]))
            lbl_auth_st.configure(fg="#64748B")
            btn_on_si.configure(state="normal")
            btn_off_si.configure(state="disabled")
        op_badge_var.set(_fmt_op_badge())

    def _pw_dialog(title, prompt_user=True, init_user="", ask_role=True, init_role="Analyst"):
        dlg = tk.Toplevel(root)
        dlg.title(title)
        dlg.transient(root)
        dlg.grab_set()
        dlg.resizable(False, False)
        frm = tk.Frame(dlg, bg="#FFFFFF", padx=18, pady=14)
        frm.pack(fill="both", expand=True)
        vu = tk.StringVar(value=init_user)
        vr = tk.StringVar(value=init_role)
        vp1, vp2 = tk.StringVar(), tk.StringVar()
        r_i = 0
        if prompt_user:
            tk.Label(frm, text="User name:", bg="#FFFFFF", font=("Segoe UI", 9, "bold")).grid(row=r_i, column=0, sticky="w", pady=4)
            eu = ttk.Entry(frm, textvariable=vu, width=26)
            eu.grid(row=r_i, column=1, padx=(8, 0), pady=4)
            r_i += 1
        if ask_role:
            tk.Label(frm, text="Role:", bg="#FFFFFF", font=("Segoe UI", 9, "bold")).grid(row=r_i, column=0, sticky="w", pady=4)
            ttk.Combobox(frm, textvariable=vr, values=list(AUTH_ROLES), state="readonly", width=23).grid(row=r_i, column=1, padx=(8, 0), pady=4)
            r_i += 1
        tk.Label(frm, text="Password:", bg="#FFFFFF", font=("Segoe UI", 9, "bold")).grid(row=r_i, column=0, sticky="w", pady=4)
        ep1 = ttk.Entry(frm, textvariable=vp1, show="*", width=26)
        ep1.grid(row=r_i, column=1, padx=(8, 0), pady=4)
        r_i += 1
        tk.Label(frm, text="Confirm password:", bg="#FFFFFF", font=("Segoe UI", 9, "bold")).grid(row=r_i, column=0, sticky="w", pady=4)
        ep2 = ttk.Entry(frm, textvariable=vp2, show="*", width=26)
        ep2.grid(row=r_i, column=1, padx=(8, 0), pady=4)
        r_i += 1
        out_res = {"ok": False}

        def _ok(*_):
            if vp1.get() != vp2.get():
                messagebox.showerror("Mismatch", "Passwords do not match.", parent=dlg)
                return
            if not vp1.get():
                messagebox.showwarning("Password Required", "Enter a password.", parent=dlg)
                return
            out_res.update({"ok": True, "user": vu.get().strip(), "role": vr.get(), "pw": vp1.get()})
            dlg.destroy()

        bf = tk.Frame(frm, bg="#FFFFFF")
        bf.grid(row=r_i, column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(bf, text="Cancel", command=dlg.destroy).pack(side="left", padx=(0, 6))
        ttk.Button(bf, text="Save", style="DXC.TButton", command=_ok).pack(side="left")
        ep2.bind("<Return>", _ok)
        root.wait_window(dlg)
        return out_res if out_res["ok"] else None

    def add_user_ui():
        if not _require_role(("Admin",), "Add User"):
            return
        res = _pw_dialog("Add user", prompt_user=True, init_user="", ask_role=True, init_role="Admin" if not load_auth()["users"] else "Analyst")
        if not res:
            return
        try:
            add_or_update_user(res["user"], res["pw"], res["role"])
            refresh_user_list()
            messagebox.showinfo("User Added", "User %r (%s) saved." % (res["user"], res["role"]))
        except AuditError as e:
            messagebox.showerror("User Error", str(e))

    def change_role_ui():
        if not _require_role(("Admin",), "Change User Role"):
            return
        uname = _sel_auth_user()
        if not uname:
            messagebox.showwarning("Select User", "Select a user from the table first.")
            return
        cur_r = get_user_role(uname)
        dlg = tk.Toplevel(root)
        dlg.title("Change role — %s" % uname)
        dlg.transient(root); dlg.grab_set(); dlg.resizable(False, False)
        frm = tk.Frame(dlg, bg="#FFFFFF", padx=18, pady=14)
        frm.pack(fill="both", expand=True)
        vr = tk.StringVar(value=cur_r)
        tk.Label(frm, text="Role for %s:" % uname, bg="#FFFFFF", font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(0, 6))
        ttk.Combobox(frm, textvariable=vr, values=list(AUTH_ROLES), state="readonly", width=22).pack(anchor="w", pady=(0, 12))
        def _save_r():
            try:
                set_user_role(uname, vr.get())
                dlg.destroy()
                refresh_user_list()
            except AuditError as e:
                messagebox.showerror("Role Error", str(e), parent=dlg)
        bf = tk.Frame(frm, bg="#FFFFFF"); bf.pack(fill="x")
        ttk.Button(bf, text="Save", style="DXC.TButton", command=_save_r).pack(side="right")
        ttk.Button(bf, text="Cancel", command=dlg.destroy).pack(side="right", padx=(0, 6))

    def reset_pw_ui():
        if not _require_role(("Admin",), "Reset User Password"):
            return
        uname = _sel_auth_user()
        if not uname:
            messagebox.showwarning("Select User", "Select a user from the table first.")
            return
        res = _pw_dialog("Reset password — %s" % uname, prompt_user=False, init_user=uname, ask_role=False)
        if not res:
            return
        try:
            add_or_update_user(uname, res["pw"], get_user_role(uname))
            refresh_user_list()
            messagebox.showinfo("Password Reset", "Password updated for %s." % uname)
        except AuditError as e:
            messagebox.showerror("Reset Error", str(e))

    def change_my_pw_ui():
        uname = (logged_in_user["name"] or var["operator"].get()).strip()
        if not uname:
            messagebox.showwarning("Operator Needed", "Set or sign in as a user first.")
            return
        res = _pw_dialog("Change my password — %s" % uname, prompt_user=False, init_user=uname, ask_role=False)
        if not res:
            return
        try:
            add_or_update_user(uname, res["pw"], get_user_role(uname))
            refresh_user_list()
            messagebox.showinfo("Password Updated", "Password updated for %s." % uname)
        except AuditError as e:
            messagebox.showerror("Error", str(e))

    def remove_user_ui():
        if not _require_role(("Admin",), "Delete User"):
            return
        uname = _sel_auth_user()
        if not uname:
            messagebox.showwarning("Select User", "Select a user from the table to delete.")
            return
        if not messagebox.askyesno("Delete User", "Delete user %r?" % uname):
            return
        try:
            remove_auth_user(uname)
            refresh_user_list()
        except AuditError as e:
            messagebox.showerror("Cannot Delete", str(e))

    def set_signin_ui(enable):
        if not _require_role(("Admin",), "Change Sign-in Setting"):
            return
        try:
            save_auth_enabled(enable)
            refresh_user_list()
            messagebox.showinfo("Sign-in Updated", "Sign-in is now %s." % ("ON" if enable else "OFF"))
        except AuditError as e:
            messagebox.showerror("Sign-in Error", str(e))

    ubtns1 = tk.Frame(auth_in, bg="#FFFFFF")
    ubtns1.pack(fill="x", pady=(0, 4))
    ttk.Button(ubtns1, text="Add user...", command=add_user_ui).pack(side="left", padx=(0, 4))
    ttk.Button(ubtns1, text="Change role...", command=change_role_ui).pack(side="left", padx=(0, 4))
    ttk.Button(ubtns1, text="Reset password...", command=reset_pw_ui).pack(side="left", padx=(0, 4))
    ttk.Button(ubtns1, text="Delete", command=remove_user_ui).pack(side="left")

    ubtns2 = tk.Frame(auth_in, bg="#FFFFFF")
    ubtns2.pack(fill="x", pady=(0, 8))
    ttk.Button(ubtns2, text="Change my password...", command=change_my_pw_ui).pack(side="left", padx=(0, 4))
    btn_on_si = ttk.Button(ubtns2, text="Turn on sign-in...", command=lambda: set_signin_ui(True))
    btn_on_si.pack(side="left", padx=(0, 4))
    btn_off_si = ttk.Button(ubtns2, text="Turn off sign-in...", command=lambda: set_signin_ui(False))
    btn_off_si.pack(side="left")

    idle_row = tk.Frame(auth_in, bg="#FFFFFF")
    idle_row.pack(fill="x", pady=(2, 6))
    v_idle_min = tk.StringVar(value=str(load_auth().get("idle_minutes", 15)))
    tk.Label(idle_row, text="Lock the screen after", bg="#FFFFFF").pack(side="left")
    sp_idle = ttk.Spinbox(idle_row, from_=0, to=240, textvariable=v_idle_min, width=5)
    sp_idle.pack(side="left", padx=6)
    tk.Label(idle_row, text="idle minutes (0 = never)", bg="#FFFFFF").pack(side="left")
    def _save_idle(*_):
        try:
            set_idle_minutes(v_idle_min.get())
        except AuditError:
            pass
    v_idle_min.trace_add("write", _save_idle)

    tk.Label(
        auth_in,
        text="Honest limits: this tells people apart and writes who did what to the activity log. It is not encryption - the files and history can still be opened by anyone who can reach this folder. Roles: Admin (everything), Analyst (run, follow-up, overrides, export), Viewer (run and look, cannot change settings). Passwords are stored only as salted PBKDF2-SHA256 hashes (600,000 iterations).",
        bg="#FFFFFF", fg="#475569", font=("Segoe UI", 8), wraplength=480, justify="left",
    ).pack(anchor="w", pady=(4, 0))
    refresh_user_list()

    st_card, st_in = make_card(p_cfg, "System Verification & Self-Test")
    st_card.pack(fill="both", expand=True)
    st_box = tk.Text(st_in, height=10, wrap="word", state="disabled", font=("Consolas", 9), bg="#0B1220", fg="#E2E8F0", relief="flat", padx=8, pady=6)

    def run_selftest_ui():
        try:
            ok, lines = run_selftest()
        except Exception as e:
            ok, lines = False, ["Self-test error: %s" % e, traceback.format_exc()]
        st_box.configure(state="normal")
        st_box.delete("1.0", "end")
        st_box.insert("end", "\n".join(lines))
        st_box.configure(state="disabled")
        record_system_event(var["operator"].get(), get_user_role(var["operator"].get()), "Feature", "SELFTEST", "SUCCESS" if ok else "FAILED", lines[-1] if lines else "")
        if ok:
            messagebox.showinfo("Self-Test", "SELFTEST PASSED")
        else:
            messagebox.showerror("Self-Test", "SELFTEST FAILED - see details")

    def run_qa_ui():
        try:
            ok_q, q_sum, q_lines = run_qa_benchmark(load_config())
        except Exception as e:
            ok_q, q_sum, q_lines = False, {"accuracy_pct": 0.0, "passed": 0, "total": 0}, ["QA benchmark error: %s" % e, traceback.format_exc()]
        st_box.configure(state="normal")
        st_box.delete("1.0", "end")
        st_box.insert("end", "\n".join(q_lines))
        st_box.configure(state="disabled")
        record_system_event(var["operator"].get(), get_user_role(var["operator"].get()), "Feature", "QA_BENCHMARK", "SUCCESS" if ok_q else "FAILED", "%.1f%% (%d/%d)" % (q_sum["accuracy_pct"], q_sum["passed"], q_sum["total"]))
        if ok_q:
            messagebox.showinfo("Audit QA Benchmark", "QA PASSED: %.1f%% accuracy (%d/%d cases)" % (q_sum["accuracy_pct"], q_sum["passed"], q_sum["total"]))
        else:
            messagebox.showerror("Audit QA Benchmark", "QA FAILED: %.1f%% accuracy (%d/%d)" % (q_sum["accuracy_pct"], q_sum["passed"], q_sum["total"]))

    st_btns = ttk.Frame(st_in)
    st_btns.pack(anchor="w", pady=(0, 8))
    ttk.Button(st_btns, text="▶  Run Built-in Self-Test", style="DXC.TButton", command=run_selftest_ui).pack(side="left", padx=(0, 8))
    ttk.Button(st_btns, text="✓  Run Audit QA Benchmark (142 Cases)", style="DXCSecondary.TButton", command=run_qa_ui).pack(side="left")
    st_box.pack(fill="both", expand=True)

    # =========================================================================
    # PAGE: ALGOSEC LIVE (read-only API via the optional fwaudit_algosec.py)
    # The core stays offline: the network code lives only in the companion
    # file, loaded here on demand.
    # =========================================================================
    p_as = pages["algosec"]
    as_state = {"mod": None, "client": None, "devices": [], "last": None, "busy": False, "listeners": []}

    def _as_notify():
        for cb_ in as_state["listeners"]:
            try:
                cb_()
            except Exception:
                logging.getLogger("fwaudit").exception("AlgoSec page listener failed")
    as_q = queue.Queue()
    as_cfg = dict(CONFIG["algosec"])
    as_cfg.update(load_config().get("algosec") or {})

    def _as_module():
        if as_state["mod"] is None:
            import importlib.util as _ilu
            pth = os.path.join(tool_dir(), "fwaudit_algosec.py")
            if not os.path.isfile(pth):
                raise AuditError("fwaudit_algosec.py was not found next to the tool (%s). Copy it there to enable AlgoSec Live." % tool_dir())
            spec_ = _ilu.spec_from_file_location("fwaudit_algosec", pth)
            mod_ = _ilu.module_from_spec(spec_)
            spec_.loader.exec_module(mod_)
            core_ = sys.modules.get(__name__)
            if core_ is None or not hasattr(core_, "run_audit"):
                import types as _types
                core_ = _types.SimpleNamespace(**globals())
            _register_module(mod_, core_)
            as_state["mod"] = mod_
        return as_state["mod"]

    as_top = tk.Frame(p_as, bg=UI["bg"])
    as_top.pack(fill="x")
    as_top.columnconfigure(0, weight=3)
    as_top.columnconfigure(1, weight=2)
    con_card, con_in = make_card(as_top, "AlgoSec connection  •  read-only")
    con_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
    opt_card_as, opt_in_as = make_card(as_top, "Daily review options")
    opt_card_as.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
    con_in.columnconfigure(1, weight=1)

    v_as_url = tk.StringVar(value=as_cfg.get("base_url", ""))
    v_as_user = tk.StringVar(value=as_cfg.get("username", "") or "")
    v_as_pw = tk.StringVar(value="")
    v_as_verify = tk.BooleanVar(value=bool(as_cfg.get("verify_tls", True)))
    v_as_ca = tk.StringVar(value=as_cfg.get("ca_file", "") or "")
    # compact 2-pair grid: 0 label | 1 field | 2 label | 3 field | 4 extra
    con_in.columnconfigure(3, weight=1)

    def _lbl(t, r, c):
        tk.Label(con_in, text=t, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 9, "bold")).grid(row=r, column=c, sticky="w", pady=3, padx=(0 if c == 0 else 10, 0))

    _lbl("Server URL", 0, 0)
    as_url_ent = ttk.Entry(con_in, textvariable=v_as_url)
    as_url_ent.grid(row=0, column=1, columnspan=4, sticky="ew", padx=6, pady=3)
    _lbl("API user", 1, 0)
    ttk.Entry(con_in, textvariable=v_as_user, width=18).grid(row=1, column=1, sticky="ew", padx=6, pady=3)
    _lbl("Password", 1, 2)
    as_pw_ent = ttk.Entry(con_in, textvariable=v_as_pw, show="•", width=18)
    as_pw_ent.grid(row=1, column=3, columnspan=2, sticky="ew", padx=6, pady=3)
    _lbl("CA file", 2, 0)
    ttk.Entry(con_in, textvariable=v_as_ca, width=18).grid(row=2, column=1, sticky="ew", padx=6, pady=3)
    ttk.Button(con_in, text="Browse", width=8, command=lambda: v_as_ca.set(
        filedialog.askopenfilename(filetypes=[("Certificates", "*.pem *.crt *.cer"), ("All", "*.*")]) or v_as_ca.get())).grid(row=2, column=2, padx=(10, 0), sticky="w")
    ttk.Checkbutton(con_in, text="Verify TLS certificate", variable=v_as_verify).grid(row=2, column=3, columnspan=2, sticky="w", padx=6)
    as_btns = tk.Frame(con_in, bg=UI["card"])
    as_btns.grid(row=3, column=0, columnspan=5, sticky="w", pady=(6, 0))
    as_conn_btn = ttk.Button(as_btns, text="🔌  Connect", style="DXC.TButton")
    as_conn_btn.pack(side="left")
    as_disc_btn = ttk.Button(as_btns, text="Disconnect", state="disabled")
    as_disc_btn.pack(side="left", padx=6)
    ttk.Button(as_btns, text="Save connection settings", command=lambda: _as_save_settings()).pack(side="left")
    as_probe_btn = ttk.Button(as_btns, text="🩺 Probe API", state="disabled")
    as_probe_btn.pack(side="left", padx=6)
    as_schema_btn = ttk.Button(as_btns, text="Export Sanitized Schema Dump", state="disabled")
    as_schema_btn.pack(side="left")
    as_ts_btn = ttk.Button(as_btns, text="🧰 Tech-support file", command=lambda: _as_techsupport())
    as_ts_btn.pack(side="left", padx=6)
    v_as_status = tk.StringVar(value="○ Not connected. The password is never saved.")
    as_status_lbl = tk.Label(con_in, textvariable=v_as_status, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 9, "bold"),
                             anchor="w", justify="left", wraplength=_px(520))
    as_status_lbl.grid(row=4, column=0, columnspan=5, sticky="ew", pady=(6, 0))
    # ---- Data source (provider): MOCK = offline development with simulated AlgoSec (default); REAL = Bank AlgoSec
    v_as_mode = tk.StringVar(value=run_mode["mode"])
    v_as_scen = tk.StringVar(value="normal")
    v_as_scen_desc = tk.StringVar(value="")
    mode_state = {"provider": None, "mock_mod": None}
    as_mode_row = tk.Frame(con_in, bg=UI["card"])
    as_mode_row.grid(row=5, column=0, columnspan=5, sticky="ew", pady=(8, 0))
    tk.Label(as_mode_row, text="Data source", bg=UI["card"], fg=UI["text"], font=("Segoe UI", 9, "bold")).pack(side="left")
    ttk.Radiobutton(as_mode_row, text="Offline development — SIMULATED AlgoSec", value="mock", variable=v_as_mode,
                    command=lambda: _as_mode_changed()).pack(side="left", padx=(8, 4))
    ttk.Radiobutton(as_mode_row, text="Real AlgoSec — Bank network only", value="real", variable=v_as_mode,
                    command=lambda: _as_mode_changed()).pack(side="left", padx=4)
    as_mock_row = tk.Frame(con_in, bg=UI["card"])
    as_mock_row.grid(row=6, column=0, columnspan=5, sticky="ew", pady=(4, 0))
    tk.Label(as_mock_row, text="Simulation scenario", bg=UI["card"], fg=UI["text"], font=("Segoe UI", 8, "bold")).pack(side="left")
    as_scen_cb = ttk.Combobox(as_mock_row, textvariable=v_as_scen, state="readonly", width=20, values=["normal"])
    as_scen_cb.pack(side="left", padx=6)
    ttk.Button(as_mock_row, text="Simulate next day of changes", command=lambda: _as_mock_next_day()).pack(side="left", padx=4)
    tk.Label(as_mock_row, textvariable=v_as_scen_desc, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8)).pack(side="left", padx=6)

    def _mock_module():
        if mode_state["mock_mod"] is None:
            import importlib.util as _ilu
            pth = os.path.join(tool_dir(), "fwaudit_mock.py")
            if not os.path.isfile(pth):
                raise AuditError("fwaudit_mock.py (offline AlgoSec simulator) was not found next to the tool (%s)." % tool_dir())
            spec_ = _ilu.spec_from_file_location("fwaudit_mock", pth)
            mod_ = _ilu.module_from_spec(spec_)
            spec_.loader.exec_module(mod_)
            mode_state["mock_mod"] = mod_
        return mode_state["mock_mod"]

    def _as_scen_changed(*_):
        try:
            M_ = _mock_module()
            v_as_scen_desc.set(M_.SCENARIOS.get(v_as_scen.get(), ""))
            if mode_state["provider"] is not None:
                mode_state["provider"].set_scenario(v_as_scen.get())
                _as_log("SIMULATION: scenario switched to '%s' — %s" % (v_as_scen.get(), M_.SCENARIOS.get(v_as_scen.get(), "")))
        except (AuditError, ValueError) as e_:
            v_as_scen_desc.set(str(e_))

    v_as_scen.trace_add("write", _as_scen_changed)

    def _as_mock_next_day():
        prov_ = mode_state.get("provider")
        if prov_ is None:
            toast("Not connected", "Connect to the simulated AlgoSec first.", "warn")
            return
        d_ = prov_.advance_day()
        _as_log("SIMULATION: day %d — new, removed and edited rules generated on the simulated firewalls." % d_)
        toast("Simulated day %d" % d_, "Rule changes were generated on the SIMULATED firewalls. Run Daily review to see them.", "info")

    def _as_apply_mode():
        """Apply the operating mode everywhere: banners, data folder, module core, caches."""
        mock_ = run_mode["mode"] == "mock"
        root.title("PolicyPulse — DXC Firewall Audit & Compliance Console v%s%s" % (
            VERSION, "  —  OFFLINE DEVELOPMENT MODE (SIMULATED ALGOSEC DATA)" if mock_ else ""))
        if mock_:
            mode_bar.pack(fill="x", before=workspace)
            as_mock_row.grid()
            as_url_ent.configure(state="disabled")
            if as_state.get("client") is None:
                v_as_status.set("○ Offline development mode: Connect starts the SIMULATED AlgoSec on this computer (127.0.0.1). "
                                "No network, no real credentials.")
                as_status_lbl.configure(fg=UI["warn"])
        else:
            mode_bar.pack_forget()
            as_mock_row.grid_remove()
            as_url_ent.configure(state="normal")
            if as_state.get("client") is None:
                v_as_status.set("○ Real AlgoSec mode (Bank network). Not connected. The password is never saved.")
                as_status_lbl.configure(fg=UI["muted"])
        rc_ = run_mode.get("real_core")
        if rc_ is not None:
            for m_ in run_mode["modules"]:
                m_.set_core(_ProvCore(rc_, mock_))
        try:                                 # defined later in run_gui; resolved at call time
            in_state["index"] = None
        except NameError:
            pass
        try:
            au_state["eng"] = None
        except NameError:
            pass
        as_state["snapshots_changed"] = True
        try:
            _as_scen_changed()
        except Exception:
            pass

    def _as_mode_changed():
        want_ = v_as_mode.get()
        if want_ == run_mode["mode"]:
            return
        if want_ == "real":
            if not _require_role(("Admin",), "Switch to real AlgoSec"):
                v_as_mode.set("mock")
                return
            if not messagebox.askyesno("Switch to REAL AlgoSec", "Real AlgoSec mode connects to the Bank AlgoSec server with your "
                                       "credentials and must be used only inside the Bank network.\n\nReal AlgoSec integration has "
                                       "NOT been tested yet (requires Bank network access).\n\nSwitch to real AlgoSec mode?"):
                v_as_mode.set("mock")
                return
        if as_state.get("client") is not None:
            _as_disconnect()
        run_mode["mode"] = want_
        _as_apply_mode()
        record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ALGOSEC_MODE", "SUCCESS",
                            "Data source switched to %s" % ("SIMULATED (offline development)" if want_ == "mock" else "REAL AlgoSec"))
        toast("Data source: %s" % ("SIMULATED AlgoSec" if want_ == "mock" else "REAL AlgoSec"),
              "Use Save connection settings to keep this choice." if want_ == "real" else "Offline development mode. No network is used.",
              "warn" if want_ == "real" else "info")

    def _init_mode_ui():
        try:
            as_scen_cb.configure(values=list(_mock_module().SCENARIOS))
        except AuditError as e_:
            v_as_scen_desc.set(str(e_))
        _as_apply_mode()

    root.after(30, _init_mode_ui)

    v_as_hits = tk.BooleanVar(value=bool(as_cfg.get("fetch_hits", True)))
    v_as_unused = tk.BooleanVar(value=bool(as_cfg.get("fetch_unused", True)))
    v_as_journal = tk.BooleanVar(value=bool(as_cfg.get("fetch_journal", True)))
    v_as_audit = tk.BooleanVar(value=True)
    for txt_, vv_ in (("Fetch rule hit counts", v_as_hits), ("Fetch unused-rule analysis (last used date)", v_as_unused),
                      ("Fetch AlgoSec change journal (24h counts)", v_as_journal),
                      ("Run PIR audit on detected changes (uses the RFC folder from Run Audit)", v_as_audit)):
        ttk.Checkbutton(opt_in_as, text=txt_, variable=vv_).pack(anchor="w", pady=2)
    tk.Label(opt_in_as, text="Daily review compares each sync with the previous one; the first sync is the baseline.",
             bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8), wraplength=_px(420), justify="left").pack(anchor="w", pady=(4, 0))

    # ---- Changes by date: choose dates + firewalls, get the change reports ----
    chg_card, chg_in = make_card(p_as, "Changes by date  •  pick dates, select firewalls below, extract")
    chg_card.pack(fill="x", pady=(10, 0))
    _yday = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
    v_chg_from = tk.StringVar(value=_yday)
    v_chg_to = tk.StringVar(value=_yday)
    v_chg_perday = tk.BooleanVar(value=True)
    v_chg_src = tk.StringVar(value="algosec")
    v_chg_audit = tk.BooleanVar(value=True)
    chg_row = tk.Frame(chg_in, bg=UI["card"])
    chg_row.pack(fill="x")
    for lbl_, vv_ in (("From", v_chg_from), ("To", v_chg_to)):
        tk.Label(chg_row, text=lbl_ + ":", bg=UI["card"], font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0 if lbl_ == "From" else 10, 4))
        ttk.Entry(chg_row, textvariable=vv_, width=11).pack(side="left")
        ttk.Button(chg_row, text="📅", width=3, command=lambda v=vv_: open_cal_picker(v)).pack(side="left", padx=(2, 0))

    def _chg_quick(kind):
        t_ = datetime.date.today()
        if kind == "yday":
            a_ = b_ = t_ - datetime.timedelta(days=1)
        elif kind == "7d":
            a_, b_ = t_ - datetime.timedelta(days=7), t_ - datetime.timedelta(days=1)
        elif kind == "today":
            a_ = b_ = t_
        else:
            a_, b_ = t_.replace(day=1), t_
        v_chg_from.set(a_.isoformat())
        v_chg_to.set(b_.isoformat())

    tk.Label(chg_row, text="", bg=UI["card"]).pack(side="left", padx=4)
    for txt_, k_ in (("Today", "today"), ("Yesterday", "yday"), ("Last 7 days", "7d"), ("This month", "month")):
        ttk.Button(chg_row, text=txt_, command=lambda k=k_: _chg_quick(k)).pack(side="left", padx=2)
    as_chg_btn = ttk.Button(chg_row, text="⬇  Extract changes", style="DXC.TButton", state="disabled")
    as_chg_btn.pack(side="right")
    chg_row2 = tk.Frame(chg_in, bg=UI["card"])
    chg_row2.pack(fill="x", pady=(8, 0))
    ttk.Checkbutton(chg_row2, text="One report per day", variable=v_chg_perday).pack(side="left")
    tk.Label(chg_row2, text="   Source:", bg=UI["card"], font=("Segoe UI", 9, "bold")).pack(side="left")
    ttk.Radiobutton(chg_row2, text="AlgoSec change report (official)", value="algosec", variable=v_chg_src).pack(side="left", padx=4)
    ttk.Radiobutton(chg_row2, text="Compare my daily snapshots", value="snapshots", variable=v_chg_src).pack(side="left", padx=4)
    ttk.Checkbutton(chg_row2, text="Run PIR audit on the result", variable=v_chg_audit).pack(side="left", padx=(14, 0))
    v_chg_hint = tk.StringVar(value="")
    tk.Label(chg_row2, textvariable=v_chg_hint, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8)).pack(side="right")

    # activity log is packed first from the bottom so the device table can
    # never squeeze it off-screen
    as_log_card, as_log_in = make_card(p_as, "AlgoSec activity")
    as_log_card.pack(side="bottom", fill="x", pady=(10, 0))
    dev_card, dev_in = make_card(p_as, "Firewalls on AlgoSec  •  select the ones to review (none selected = all)")
    dev_card.pack(fill="both", expand=True, pady=(10, 0))
    dev_bar = tk.Frame(dev_in, bg=UI["card"])
    dev_bar.pack(fill="x", pady=(0, 6))
    v_as_flt = tk.StringVar(value="")
    tk.Label(dev_bar, text="Filter:", bg=UI["card"], font=("Segoe UI", 8, "bold")).pack(side="left")
    ttk.Entry(dev_bar, textvariable=v_as_flt, width=24).pack(side="left", padx=(4, 8))
    as_daily_btn = ttk.Button(dev_bar, text="▶  Daily review (sync + diff)", style="DXC.TButton", state="disabled")
    as_daily_btn.pack(side="left", padx=(0, 6))
    as_opt_btn = ttk.Button(dev_bar, text="⚡  AlgoSec optimisation", style="DXCSecondary.TButton", state="disabled")
    as_opt_btn.pack(side="left", padx=(0, 6))
    as_ip_btn = ttk.Button(dev_bar, text="🔍  Find rules by IP", style="DXCSecondary.TButton", state="disabled")
    as_ip_btn.pack(side="left", padx=(0, 6))
    as_tight_btn = ttk.Button(dev_bar, text="✂  Rule tightening", style="DXCSecondary.TButton", state="disabled")
    as_tight_btn.pack(side="left", padx=(0, 6))
    dev_bar2 = tk.Frame(dev_in, bg=UI["card"])
    dev_bar2.pack(fill="x", pady=(0, 6))
    ttk.Button(dev_bar2, text="Select all", command=lambda: as_tree.selection_set(as_tree.get_children())).pack(side="left")
    ttk.Button(dev_bar2, text="Clear", command=lambda: as_tree.selection_remove(as_tree.selection())).pack(side="left", padx=4)
    v_as_selcount = tk.StringVar(value="")
    tk.Label(dev_bar2, textvariable=v_as_selcount, bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 9, "bold")).pack(side="left", padx=8)
    ttk.Button(dev_bar, text="Open data folder", command=lambda: _as_open_data()).pack(side="right")
    as_to_opt = ttk.Button(dev_bar, text="→ Rule Optimiser", state="disabled")
    as_to_opt.pack(side="right", padx=4)
    as_to_dec = ttk.Button(dev_bar, text="→ IP Decom", state="disabled")
    as_to_dec.pack(side="right", padx=4)

    as_cols = ("Firewall", "Tab", "Brand", "Device IP", "Last Report", "Rules", "Added", "Removed", "Edited", "0-hit")
    as_tree_wrap = tk.Frame(dev_in, bg=UI["card"])
    as_tree_wrap.pack(fill="both", expand=True)
    as_tree = ttk.Treeview(as_tree_wrap, columns=as_cols, show="headings", selectmode="extended", height=4)
    for c_, w_ in zip(as_cols, (230, 110, 120, 110, 150, 70, 70, 75, 70, 60)):
        as_tree.heading(c_, text=c_)
        as_tree.column(c_, width=w_, anchor="w" if c_ in ("Firewall", "Tab", "Brand", "Device IP", "Last Report") else "center")
    make_sortable(as_tree, as_cols)
    as_tree.tag_configure("chg", background=UI["warn_soft"])
    as_tree.tag_configure("err", background=UI["bad_soft"])
    as_sb = ttk.Scrollbar(as_tree_wrap, orient="vertical", command=as_tree.yview)
    as_tree.configure(yscrollcommand=as_sb.set)
    as_sb.pack(side="right", fill="y")
    as_tree.pack(side="left", fill="both", expand=True)

    as_log = tk.Text(as_log_in, height=4, wrap="word", state="disabled", font=("Consolas", 9),
                     bg=UI["nav"], fg="#E2E8F0", relief="flat", padx=8, pady=6)
    as_log.pack(fill="x")

    def _as_log(msg):
        as_q.put(("log", redact_event_text(msg)))

    def _as_settings():
        s_ = dict(as_cfg)
        s_.update({"base_url": v_as_url.get().strip(), "username": v_as_user.get().strip(),
                   "verify_tls": bool(v_as_verify.get()), "ca_file": v_as_ca.get().strip(),
                   "fetch_hits": bool(v_as_hits.get()), "fetch_unused": bool(v_as_unused.get()),
                   "fetch_journal": bool(v_as_journal.get()), "data_dir": _as_data_dir_name(), "mode": run_mode["mode"]})
        return s_

    def _as_save_settings():
        if not _require_role(("Admin",), "Save AlgoSec settings"):
            return
        cfg_path = os.path.join(tool_dir(), CONFIG_FILE)
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                user_cfg = json.load(f)
        except (OSError, ValueError):
            user_cfg = {}
        s_ = _as_settings()
        user_cfg.setdefault("algosec", {}).update(dict((k, s_[k]) for k in (
            "base_url", "username", "verify_tls", "ca_file", "fetch_hits", "fetch_unused", "fetch_journal", "mode")))
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(user_cfg, f, indent=2)
        as_cfg.update(user_cfg["algosec"])
        toast("AlgoSec settings saved", "Server, user and options saved. The password is not stored.", "ok")

    def _as_selected_devices():
        sel_ = set(as_tree.selection())
        devs_ = [d for d in as_state["devices"] if d["tree"] in sel_] if sel_ else [
            d for d in as_state["devices"] if as_tree.exists(d["tree"])]
        return devs_

    def _as_render_devices():
        q_ = v_as_flt.get().strip().lower()
        last_ = as_state.get("last") or {}
        by_dev = dict((r["device"]["tree"], r) for r in last_.get("results", []))
        errs_ = set(d["tree"] for d, _e in last_.get("errors", []))
        as_tree.delete(*as_tree.get_children())
        cfg_ = load_config()
        for d in as_state["devices"]:
            if q_ and q_ not in (d["display"] + " " + d["tree"] + " " + d["brand"]).lower():
                continue
            r_ = by_dev.get(d["tree"])
            df_ = (r_ or {}).get("diff")
            vals_ = (d["display"], _tab_for_device(d["display"], cfg_), d["brand"], d["ip"], d["last_report"],
                     r_["rules"] if r_ else "", len(df_["added"]) if df_ else ("base" if r_ else ""),
                     len(df_["removed"]) if df_ else "", len(df_["edited"]) if df_ else "",
                     r_["zero_hit"] if r_ else "")
            tag_ = ("err",) if d["tree"] in errs_ else (("chg",) if df_ and (df_["added"] or df_["removed"] or df_["edited"]) else ())
            as_tree.insert("", "end", iid=d["tree"], values=vals_, tags=tag_)

    v_as_flt.trace_add("write", lambda *_: _as_render_devices())

    def _as_set_busy(on, text=None):
        as_state["busy"] = on
        st_ = "disabled" if on or as_state["client"] is None else "normal"
        for b_ in (as_daily_btn, as_opt_btn, as_ip_btn, as_tight_btn, as_chg_btn, as_probe_btn, as_schema_btn):
            b_.configure(state=st_)
        as_conn_btn.configure(state="disabled" if on else "normal")
        set_busy(text if on else None)

    def _as_thread(fn, label):
        if as_state["busy"]:
            toast("AlgoSec is busy", "Wait for the current task to finish.", "warn")
            return
        _as_set_busy(True, label)

        def run_():
            try:
                as_q.put(("ok", fn()))
            except Exception as e_:
                as_q.put(("err", (label, str(e_))))
        threading.Thread(target=run_, daemon=True).start()

    def _as_connect():
        if run_mode["mode"] == "mock":
            try:
                m_, M_ = _as_module(), _mock_module()
            except AuditError as e_:
                messagebox.showerror("AlgoSec Live", str(e_))
                return
            if mode_state["provider"] is None:
                mode_state["provider"] = M_.MockAlgoSecProvider(m_, scenario=v_as_scen.get() or "normal")
            prov_ = mode_state["provider"]
            prov_.set_scenario(v_as_scen.get() or "normal")
            s_ = prov_.client_settings(_as_settings(), timeout=4)
            user_, pw_ = prov_.credentials()
            v_as_pw.set("")

            def work_mock():
                cl_ = m_.client_from_settings(s_, log=_as_log)
                cl_.simulated, cl_.scenario = True, prov_.scenario
                cl_.login(user_, pw_)
                return ("connected", cl_, cl_.devices())
            _as_thread(work_mock, "Starting the SIMULATED AlgoSec (offline)…")
            return
        if not v_as_url.get().strip():
            messagebox.showwarning("AlgoSec", "Enter the Bank AlgoSec server URL (https://…). It is not preset.")
            return
        if not v_as_user.get().strip() or not v_as_pw.get():
            messagebox.showwarning("AlgoSec", "Enter the API user and password.")
            return
        try:
            m_ = _as_module()
        except AuditError as e_:
            messagebox.showerror("AlgoSec Live", str(e_))
            return
        s_ = _as_settings()
        pw_ = v_as_pw.get()
        v_as_pw.set("")

        def work():
            cl_ = m_.client_from_settings(s_, log=_as_log)
            cl_.login(s_["username"], pw_)
            devs_ = cl_.devices()
            return ("connected", cl_, devs_)
        _as_thread(work, "Connecting to AlgoSec…")

    def _as_disconnect():
        cl_ = as_state.get("client")
        as_state["client"] = None
        if cl_ is not None:
            threading.Thread(target=cl_.logout, daemon=True).start()
        v_as_status.set("○ Disconnected.")
        as_status_lbl.configure(fg=UI["muted"])
        offline_pill.configure(text="● OFFLINE", bg=UI["ok_soft"], fg=UI["ok"])
        as_disc_btn.configure(state="disabled")
        _as_set_busy(False)
        _as_notify()

    def _as_daily():
        m_, cl_ = as_state["mod"], as_state["client"]
        s_ = _as_settings()
        devs_ = _as_selected_devices()
        if not devs_:
            toast("No firewalls", "Load the device list first.", "warn")
            return
        _as_thread(lambda: ("daily", m_.run_daily(cl_, s_, devices=devs_, base_dir=tool_dir(), progress=_as_log,
                                                  cfg=load_config())),
                   "Daily review: syncing %d firewall(s)…" % len(devs_))

    def _as_optimize():
        m_, cl_ = as_state["mod"], as_state["client"]
        devs_ = _as_selected_devices()
        _as_thread(lambda: ("opt", m_.run_optimization(cl_, _as_settings(), devs_, base_dir=tool_dir(), progress=_as_log)),
                   "Fetching AlgoSec optimisation data…")

    def _as_find_ip():
        from tkinter import simpledialog
        txt_ = simpledialog.askstring("Find rules by IP", "IP addresses (comma or space separated):", parent=root)
        ips_ = [x for x in re.split(r"[\s,;]+", txt_ or "") if x]
        if not ips_:
            return
        m_, cl_ = as_state["mod"], as_state["client"]
        _as_thread(lambda: ("ip", m_.find_ips(cl_, _as_settings(), ips_, base_dir=tool_dir())),
                   "Searching AlgoSec for %d IP(s)…" % len(ips_))

    def _as_changes(allow_oor=False):
        m_, cl_ = as_state["mod"], as_state["client"]
        devs_ = _as_selected_devices()
        if not devs_:
            toast("No firewalls", "Connect and load the firewall list first.", "warn")
            return
        try:
            d_a = datetime.datetime.strptime(v_chg_from.get().strip(), "%Y-%m-%d").date()
            d_b = datetime.datetime.strptime(v_chg_to.get().strip(), "%Y-%m-%d").date()
        except ValueError:
            messagebox.showwarning("Dates", "Use dates like 2026-11-27 (or the 📅 picker).")
            return
        if d_b < d_a:
            d_a, d_b = d_b, d_a
        n_days = (d_b - d_a).days + 1
        n_rep = len(devs_) * (n_days if v_chg_perday.get() else 1)
        if n_days > 92:
            messagebox.showwarning("Dates", "Choose at most 92 days at a time.")
            return
        if n_rep > 200 and not messagebox.askyesno(
                "Many reports", "This downloads %d reports (%d firewalls x %d days). Continue?" % (n_rep, len(devs_), n_days)):
            return
        src_ = v_chg_src.get()
        _as_thread(lambda: ("changes", m_.extract_changes(cl_ if src_ == "algosec" else None, _as_settings(), devs_, d_a, d_b,
                                                          per_day=bool(v_chg_perday.get()), source=src_,
                                                          base_dir=tool_dir(), progress=_as_log, allow_out_of_range=allow_oor)),
                   "Extracting changes %s → %s for %d firewall(s)…" % (d_a, d_b, len(devs_)))

    def _as_tighten():
        m_, cl_ = as_state["mod"], as_state["client"]
        devs_ = _as_selected_devices()
        _as_thread(lambda: ("tighten", m_.run_tightening(cl_, _as_settings(), devs_, base_dir=tool_dir(), progress=_as_log)),
                   "Rule tightening analysis for %d firewall(s)…" % len(devs_))

    def _as_probe():
        m_, cl_ = as_state["mod"], as_state["client"]
        if not _confirm_inspection("Probe API", m_.PROBE_ENDPOINT_KEYS):
            return
        sel_ = _as_selected_devices()
        _as_thread(lambda: ("probe", m_.run_probe(cl_, _as_settings(), base_dir=tool_dir(),
                                                  device=sel_[0] if len(sel_) == 1 else None, progress=_as_log)),
                   "Probing AlgoSec API…")

    def _confirm_inspection(kind_, keys_):
        """API inspection runs only when an authorised operator starts it and has seen what will be queried."""
        cl_ = as_state.get("client")
        if cl_ is None:
            return False
        if run_mode["mode"] == "real" and not _require_role(("Admin", "Analyst"), kind_):
            return False
        lines_ = ["%-5s %s" % tuple(cl_.endpoints.get(k_, ("?", k_))) for k_ in keys_]
        return messagebox.askyesno(kind_, "%s will send these READ-ONLY requests to %s:\n\n%s\n\nNo firewall configuration is changed, "
                                   "no rule is deployed and no credentials are exported. Continue?" % (
                                       kind_, "the SIMULATED AlgoSec on this computer" if getattr(cl_, "simulated", False)
                                       else "the AlgoSec server", "\n".join(lines_)))

    def _as_schema_dump():
        m_, cl_ = as_state["mod"], as_state["client"]
        if not _confirm_inspection("Export Sanitized Schema Dump", m_.SCHEMA_ENDPOINT_KEYS):
            return
        sel_ = _as_selected_devices()
        lab_ = "SIMULATED" if getattr(cl_, "simulated", False) else "REAL"
        _as_thread(lambda: ("schema", m_.schema_dump(cl_, _as_settings(), base_dir=tool_dir(), device=sel_[0] if len(sel_) == 1 else None,
                                                     source_label=lab_, progress=_as_log)),
                   "Recording sanitized API schema…")

    def _as_sel_changed(_e=None):
        n_sel, n_all = len(as_tree.selection()), len(as_tree.get_children())
        v_as_selcount.set(("%d of %d firewall(s) selected" % (n_sel, n_all)) if n_sel else ("All %d firewall(s) will be used" % n_all if n_all else ""))

    as_tree.bind("<<TreeviewSelect>>", _as_sel_changed)

    def _as_snap_hint():
        try:
            dts_ = as_state["mod"].snapshot_dates(_as_settings(), tool_dir()) if as_state["mod"] else []
        except Exception:
            dts_ = []
        v_chg_hint.set(("Snapshots stored: %d day(s), %s → %s" % (len(dts_), dts_[0], dts_[-1])) if dts_ else "No daily snapshots yet")

    def _as_data_dir_name():
        # simulated data is kept apart so it can never mix with real Bank data
        return "algosec_data_SIMULATED" if run_mode["mode"] == "mock" else (as_cfg.get("data_dir") or "algosec_data")

    def _as_data_root():
        d_ = _as_data_dir_name()
        return d_ if os.path.isabs(d_) else os.path.join(tool_dir(), d_)

    def _as_open_data():
        d_ = _as_data_root()
        if os.path.isdir(d_):
            _open_path(d_)
        else:
            toast("No AlgoSec data yet", "Run a daily review first.", "warn")

    def _as_latest_rulebase():
        rb_ = os.path.join(_as_data_root(), "rulebase")
        subs_ = sorted(d for d in (os.listdir(rb_) if os.path.isdir(rb_) else []) if os.path.isdir(os.path.join(rb_, d)))
        return os.path.join(rb_, subs_[-1]) if subs_ else None

    def _as_to_decom():
        d_ = _as_latest_rulebase()
        if d_:
            v_dec_dir.set(d_)
            select_page("decom")
            toast("IP Decom ready", "Rulebase folder set to the latest AlgoSec sync. Paste the retiring IPs and scan.", "ok")

    def _as_to_opt():
        d_ = _as_latest_rulebase()
        if d_:
            v_opt_dir.set(d_)
            select_page("opt")
            run_opt_scan()

    as_conn_btn.configure(command=_as_connect)
    as_disc_btn.configure(command=_as_disconnect)
    as_daily_btn.configure(command=_as_daily)
    as_opt_btn.configure(command=_as_optimize)
    as_ip_btn.configure(command=_as_find_ip)
    as_chg_btn.configure(command=_as_changes)
    as_tight_btn.configure(command=_as_tighten)
    as_probe_btn.configure(command=_as_probe)
    as_schema_btn.configure(command=_as_schema_dump)

    def _as_techsupport():
        """Masked diagnostic bundle (fwaudit_diag.py): local files only, no network; works connected or not."""
        p_ = os.path.join(tool_dir(), "fwaudit_diag.py")
        if not os.path.isfile(p_):
            messagebox.showerror("Tech-support file", "fwaudit_diag.py is missing next to the program.")
            return
        if not messagebox.askyesno("Tech-support file",
                                   "Create a masked tech-support file for diagnosing PolicyPulse?\n\n"
                                   "It contains the device list (names replaced by DEV-nnn), snapshot statistics, the latest probe / "
                                   "schema dump, the end of fwaudit.log and the System Logs events. Server, users, IP addresses, "
                                   "sessions and passwords are masked; it is checked for leaks before it is written.\n\n"
                                   "The key file (DEV-nnn -> real name) is saved next to it and must stay in the Bank.%s"
                                   % ("" if as_state.get("client") is not None else
                                      "\n\nNOT connected to AlgoSec: only device names from stored snapshots are known for masking. "
                                      "Connect first for the most complete masking.")):
            return
        cl_ = as_state.get("client")
        devs_ = list(getattr(cl_, "_last_all_devices", None) or as_state.get("devices") or []) if cl_ is not None else []

        def work(prog_=None):
            import importlib.util
            spec_ = importlib.util.spec_from_file_location("fwaudit_diag", p_)
            D_ = importlib.util.module_from_spec(spec_)
            spec_.loader.exec_module(D_)
            try:
                return D_.build_techsupport(tool_dir(), devices=devs_, settings=_as_settings(), client=cl_)
            except D_.DiagError as e_:
                raise AuditError(str(e_))

        def done(r_):
            record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "TECHSUPPORT_FILE", "SUCCESS",
                                "%d file(s), %d device pseudonym(s)" % (len(r_["files"]), r_["devices"]))
            _as_log("Tech-support file: %s (key file kept beside it: %s)" % (r_["zip"], os.path.basename(r_["key"])))
            toast("Tech-support file ready", "%s\nThe KEY file next to it stays in the Bank." % os.path.basename(r_["zip"]), "ok",
                  action=("Open folder", lambda p=os.path.dirname(r_["zip"]): _open_path(p)), ms=12000)
        _pg_run("techsupport", work, done, "Creating the masked tech-support file…", lambda i, n, t: None)
    as_to_dec.configure(command=_as_to_decom)
    as_to_opt.configure(command=_as_to_opt)
    as_pw_ent.bind("<Return>", lambda _e: _as_connect())
    if _as_latest_rulebase():
        as_to_dec.configure(state="normal")
        as_to_opt.configure(state="normal")

    def _as_poll():
        try:
            while True:
                kind_, pl_ = as_q.get_nowait()
                if kind_ == "log":
                    as_log.configure(state="normal")
                    as_log.insert("end", "%s  %s\n" % (datetime.datetime.now().strftime("%H:%M:%S"), pl_))
                    as_log.see("end")
                    as_log.configure(state="disabled")
                    continue
                if kind_ == "err":
                    _as_set_busy(False)
                    lab_, msg_ = pl_
                    msg_ = _ui_error_text(msg_)
                    v_as_status.set("✕ " + msg_.split("\n")[0][:220])
                    as_status_lbl.configure(fg=UI["bad"])
                    _as_log("ERROR: " + msg_)
                    record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Error", "ALGOSEC", "FAILED", msg_[:300])
                    messagebox.showerror("AlgoSec", msg_)
                    continue
                what_ = pl_[0]
                if what_ == "connected":
                    as_state["client"], as_state["devices"] = pl_[1], pl_[2]
                    _as_set_busy(False)
                    sim_ = getattr(pl_[1], "simulated", False)
                    if sim_:
                        ex_ = list(getattr(pl_[1], "excluded_devices", None) or [])
                        v_as_status.set("● Connected to the SIMULATED AlgoSec (offline, %s, scenario '%s') — %d SIMULATED firewall(s)%s. "
                                        "NOT real Bank data." % (pl_[1].base, getattr(pl_[1], "scenario", ""), len(pl_[2]),
                                                                 (", %d non-firewall / group entries hidden" % len(ex_)) if ex_ else ""))
                        as_status_lbl.configure(fg=UI["warn"])
                        offline_pill.configure(text="● SIMULATED ALGOSEC", bg=UI["warn_soft"], fg=UI["warn"])
                    else:
                        ex_ = list(getattr(pl_[1], "excluded_devices", None) or [])
                        v_as_status.set("● Connected to %s as %s — %d firewall(s) visible.%s" % (
                            pl_[1].base, pl_[1].username, len(pl_[2]),
                            ("  %d non-firewall / group entr%s hidden (routers, switches, parent groups) — see the log."
                             % (len(ex_), "y" if len(ex_) == 1 else "ies")) if ex_ else ""))
                        as_status_lbl.configure(fg=UI["ok"])
                        offline_pill.configure(text="● ALGOSEC LIVE", bg=UI["primary_soft"], fg=UI["primary_hover"])
                    as_disc_btn.configure(state="normal")
                    _as_render_devices()
                    _as_sel_changed()
                    _as_snap_hint()
                    _as_notify()
                    record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ALGOSEC_CONNECT", "SUCCESS", pl_[1].base)
                    if sim_:
                        toast("Connected to SIMULATED AlgoSec", "%d simulated firewall(s). Offline development mode — not real Bank data." % len(pl_[2]), "warn")
                    else:
                        toast("Connected to AlgoSec", "%d firewall(s) available. Read-only access." % len(pl_[2]), "ok")
                    continue
                _as_set_busy(False)
                if what_ == "daily":
                    out_ = pl_[1]
                    as_state["last"] = out_
                    _as_render_devices()
                    _as_snap_hint()
                    as_state["snapshots_changed"] = True
                    _as_notify()
                    as_to_dec.configure(state="normal")
                    as_to_opt.configure(state="normal")
                    v_dec_dir.set(out_["dirs"]["rulebase"])
                    v_opt_dir.set(out_["dirs"]["rulebase"])
                    n_a = sum(len(r["diff"]["added"]) for r in out_["results"] if r["diff"])
                    n_r = sum(len(r["diff"]["removed"]) for r in out_["results"] if r["diff"])
                    n_e = sum(len(r["diff"]["edited"]) for r in out_["results"] if r["diff"])
                    record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ALGOSEC_DAILY", "SUCCESS",
                                        "%d fw, +%d -%d ~%d" % (len(out_["results"]), n_a, n_r, n_e))
                    has_chg = any(r["change_report"] for r in out_["results"])
                    if out_["baseline_only"]:
                        toast("Baseline stored", "%d firewall(s) synced. Changes will be detected from the next sync."
                              % len(out_["results"]), "ok", action=("Open daily review", lambda p=out_["review"]: _open_path(p)), ms=9000)
                    else:
                        toast("Daily review ready", "%d added · %d removed · %d edited rule(s) across %d firewall(s)%s."
                              % (n_a, n_r, n_e, len(out_["results"]), ("; %d failed" % len(out_["errors"])) if out_["errors"] else ""),
                              "warn" if (n_a or n_r or n_e) else "ok",
                              action=("Open daily review", lambda p=out_["review"]: _open_path(p)), ms=9000)
                    if has_chg and v_as_audit.get():
                        if not var["rfc"].get().strip():
                            toast("PIR audit skipped", "Set the RFC Port Sheets Folder on Run Audit, then press Run Audit.", "warn")
                            var["algosec"].set(out_["dirs"]["changes"])
                        else:
                            var["algosec"].set(out_["dirs"]["changes"])
                            select_page("dash")
                            go()
                elif what_ == "changes":
                    c_ = pl_[1]
                    if c_.get("needs_confirmation"):
                        oor_ = c_["out_of_range"]
                        if messagebox.askyesno("Snapshots outside the requested period", "No stored snapshots bound the requested period "
                                               "for %d firewall/period(s):\n\n%s\n\nCompare the available snapshots instead? Reports are marked "
                                               "OUT-OF-RANGE FALLBACK with the real dates." % (len(oor_), "\n".join(
                                                   "%s: requested %s..%s, available %s -> %s" % (o_["device"], o_["requested"][0], o_["requested"][1],
                                                                                                 o_["candidate"][0], o_["candidate"][1]) for o_ in oor_[:12]))):
                            root.after(50, lambda: _as_changes(True))
                            continue
                    if c_.get("fallback"):
                        _as_log("NOTICE: " + c_["hint"])
                    n_chg = sum(int(r["rule_changes"] or 0) for r in c_["files"] if str(r["rule_changes"]).isdigit())
                    record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ALGOSEC_CHANGES",
                                        "SUCCESS" if c_["files"] else "FAILED",
                                        "%s..%s %d report(s), %d failed" % (c_["from"], c_["to"], len(c_["files"]), len(c_["errors"])))
                    nc_ = c_.get("no_changes") or []
                    if not c_["files"] and nc_ and not c_["errors"]:
                        messagebox.showinfo("No changes", "AlgoSec reports no changes for %d firewall/period(s) %s → %s.\n\n%s" % (
                            len(nc_), c_["from"], c_["to"], "\n".join("%s: %s" % (r_["device"], r_["note"]) for r_ in nc_[:8])))
                    elif not c_["files"]:
                        messagebox.showwarning("No change reports", (c_["hint"] or "No reports could be extracted.") +
                                               ("\n\nAlgoSec reports no changes for %d firewall/period(s)." % len(nc_) if nc_ else "") +
                                               "\n\nDetails:\n" + "\n".join("• " + e[3] for e in c_["errors"][:6]))
                    else:
                        toast("Changes extracted", "%d report(s), %d rule change(s), %s → %s%s." % (
                            len(c_["files"]), n_chg, c_["from"], c_["to"], ("; %d failed" % len(c_["errors"])) if c_["errors"] else ""),
                            "warn" if c_["errors"] else "ok",
                            action=("Open change index", lambda p=c_["index"]: _open_path(p)), ms=9000)
                        var["algosec"].set(c_["folder"])
                        if v_chg_audit.get():
                            if var["rfc"].get().strip():
                                select_page("dash")
                                go()
                            else:
                                toast("PIR audit not started", "Set the RFC Port Sheets Folder on Run Audit; the change folder is already filled in.", "warn")
                    _as_snap_hint()
                elif what_ == "tighten":
                    t_ = pl_[1]
                    record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ALGOSEC_TIGHTEN", "SUCCESS",
                                        "%d fields, %d drafts" % (t_["rules"], t_["draft_count"]))
                    toast("Rule tightening ready", "%d rule field(s) with unused IPs/ports (%d ranges). %d FireFlow draft(s) written — not submitted."
                          % (t_["rules"], t_["unused_ranges"], t_["draft_count"]), "warn" if t_["rules"] else "ok",
                          action=("Open tightening plan", lambda p=t_["path"]: _open_path(p)), ms=9000)
                elif what_ == "schema":
                    sd_ = pl_[1]
                    _as_log("Sanitized schema dump (%d endpoints, values masked): %s" % (sd_["endpoints"], sd_["path"]))
                    if sd_["failed"]:
                        _as_log("Schema dump - endpoints without a usable answer: %s" % ", ".join(sd_["failed"]))
                    record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ALGOSEC_SCHEMA_DUMP", "SUCCESS",
                                        "%d endpoint(s), %d without answer" % (sd_["endpoints"], len(sd_["failed"])))
                    toast("Sanitized schema dump saved", "%d endpoint(s); key names and types only — IPs, names, comments and tokens masked."
                          % sd_["endpoints"], "ok", action=("Open file", lambda p=sd_["path"]: _open_path(p)), ms=9000)
                elif what_ == "probe":
                    pr_ = pl_[1]
                    toast("API probe finished", "Working: %d · Not available: %d. Saved field names only (no data)."
                          % (len(pr_["ok"]), len(pr_["failed"])), "ok" if not pr_["failed"] else "warn",
                          action=("Open probe file", lambda p=pr_["path"]: _open_path(p)), ms=9000)
                    _as_log("Probe OK: %s" % (", ".join(pr_["ok"]) or "-"))
                    _as_log("Probe not available: %s" % (", ".join(pr_["failed"]) or "-"))
                elif what_ == "opt":
                    o_ = pl_[1]
                    toast("AlgoSec optimisation ready", " · ".join("%s %d" % (k, v) for k, v in o_["counts"].items() if v) or "No findings.",
                          "ok", action=("Open workbook", lambda p=o_["path"]: _open_path(p)), ms=9000)
                elif what_ == "ip":
                    r_ = pl_[1]
                    toast("IP search finished", "%d rule(s) reference the searched IP(s)." % len(r_["rows"]),
                          "warn" if r_["rows"] else "ok", action=("Open workbook", lambda p=r_["path"]: _open_path(p)), ms=9000)
        except queue.Empty:
            pass
        root.after(200, _as_poll)

    root.after(200, _as_poll)

    def _as_on_destroy(ev):
        if ev.widget is root and as_state.get("client") is not None:
            try:
                as_state["client"].logout()
            except Exception:
                pass

    root.bind("<Destroy>", _as_on_destroy, add="+")

    # =========================================================================
    # PAGES: ALGOSEC OPTIMIZATION + RULE TIGHTENING
    # Analysis/report logic lives in fwaudit_tightening.py (no network);
    # AlgoSec calls in fwaudit_algosec.py. The connection is the one opened on
    # the AlgoSec Live page. Nothing here changes a firewall.
    # =========================================================================
    rv_state = {"mod": None}

    def _tight_module():
        if rv_state["mod"] is None:
            import importlib.util as _ilu
            pth = os.path.join(tool_dir(), "fwaudit_tightening.py")
            if not os.path.isfile(pth):
                raise AuditError("fwaudit_tightening.py was not found next to the tool (%s)." % tool_dir())
            spec_ = _ilu.spec_from_file_location("fwaudit_tightening", pth)
            mod_ = _ilu.module_from_spec(spec_)
            spec_.loader.exec_module(mod_)
            core_ = sys.modules.get(__name__)
            if core_ is None or not hasattr(core_, "run_audit"):
                import types as _types
                core_ = _types.SimpleNamespace(**globals())
            _register_module(mod_, core_)
            rv_state["mod"] = mod_
        return rv_state["mod"]

    def _rv_paths():
        r_ = _as_data_root()
        return {"reviews": os.path.join(r_, "fwaudit_reviews_SIMULATED.json") if run_mode["mode"] == "mock" else os.path.join(tool_dir(), "fwaudit_reviews.json"),
                "trail": os.path.join(r_, "audit", "review_trail.jsonl"),
                "exports": os.path.join(r_, "exports")}

    def _rv_store():
        T_ = _tight_module()
        p_ = _rv_paths()
        return T_.ReviewStore(p_["reviews"]), T_.AuditTrail(p_["trail"])

    pg_q = queue.Queue()
    pg_state = {"busy": None, "on_prog": None}

    def _pg_run(page_key, work, done, label, on_prog=None):
        if pg_state["busy"] or as_state.get("busy"):
            toast("Please wait", "Another AlgoSec task is still running.", "warn")
            return False
        pg_state["busy"], pg_state["on_prog"] = page_key, on_prog
        set_busy(label)

        def run_():
            try:
                res_ = work(lambda i, n, t: pg_q.put(("prog", (i, n, t))))
                pg_q.put(("done", (done, res_)))
            except Exception as e_:
                logging.getLogger("fwaudit").error("%s failed:\n%s", label, traceback.format_exc())
                pg_q.put(("err", (label, str(e_))))
        threading.Thread(target=run_, daemon=True).start()
        return True

    def _pg_poll():
        try:
            while True:
                k_, pl_ = pg_q.get_nowait()
                if k_ == "prog":
                    if pg_state["on_prog"]:
                        pg_state["on_prog"](*pl_)
                    continue
                busy_page = pg_state["busy"]
                pg_state["busy"] = None
                set_busy(None)
                if k_ == "done":
                    fn_, res_ = pl_
                    fn_(res_)
                else:
                    lab_, msg_ = pl_
                    msg_ = _ui_error_text(msg_)          # sanitize BEFORE it is persisted or shown
                    if pg_state["on_prog"]:
                        pg_state["on_prog"](0, 0, "Failed")
                    record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Error",
                                        (busy_page or "ALGOSEC").upper(), "FAILED", msg_[:300])
                    messagebox.showerror(lab_, msg_)
        except queue.Empty:
            pass
        root.after(200, _pg_poll)

    root.after(200, _pg_poll)

    def _kpi_strip(parent, items):
        fr_ = tk.Frame(parent, bg=UI["bg"])
        fr_.pack(fill="x", pady=(0, 8))
        vars_ = {}
        for i_, (k_, lab_, col_) in enumerate(items):
            c_ = tk.Frame(fr_, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"])
            c_.grid(row=0, column=i_, sticky="nsew", padx=(0 if i_ == 0 else 6, 0))
            fr_.columnconfigure(i_, weight=1)
            tk.Frame(c_, bg=col_, height=3).pack(fill="x")
            v_ = tk.StringVar(value="—")
            tk.Label(c_, textvariable=v_, bg=UI["card"], fg=col_, font=("Segoe UI", 16, "bold"), anchor="w", padx=12).pack(fill="x", pady=(4, 0))
            tk.Label(c_, text=lab_, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8, "bold"), anchor="w", padx=12).pack(fill="x", pady=(0, 6))
            vars_[k_] = v_
        return vars_

    def _conn_banner(parent):
        fr_ = tk.Frame(parent, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"], padx=12, pady=6)
        fr_.pack(fill="x", pady=(0, 8))
        v_ = tk.StringVar()
        lb_ = tk.Label(fr_, textvariable=v_, bg=UI["card"], font=("Segoe UI", 9, "bold"), anchor="w")
        lb_.pack(side="left", fill="x", expand=True)
        bt_ = ttk.Button(fr_, text="Open AlgoSec Live to connect", command=lambda: select_page("algosec"))
        bt_.pack(side="right")

        def upd():
            cl_ = as_state.get("client")
            if cl_ is not None and getattr(cl_, "simulated", False):
                v_.set("● Connected to the SIMULATED AlgoSec (offline development mode, scenario '%s') — %d SIMULATED firewall(s)  •  "
                       "NOT real Bank data" % (getattr(cl_, "scenario", ""), len(as_state["devices"])))
                lb_.configure(fg=UI["warn"])
                bt_.configure(text="Connection settings")
            elif cl_ is not None:
                v_.set("● Connected to %s as %s — %d firewall(s) in inventory  •  read-only" % (cl_.base, cl_.username, len(as_state["devices"])))
                lb_.configure(fg=UI["ok"])
                bt_.configure(text="Connection settings")
            else:
                v_.set("○ Not connected to AlgoSec. Connect on the AlgoSec Live page (the connection is shared).")
                lb_.configure(fg=UI["warn"])
                bt_.configure(text="Open AlgoSec Live to connect")
        upd()
        return upd

    def _fw_picker(parent, on_change=None):
        card_, in_ = make_card(parent, "1  Select firewall(s)")
        bar_ = tk.Frame(in_, bg=UI["card"])
        bar_.pack(fill="x", pady=(0, 4))
        v_q = tk.StringVar()
        tk.Label(bar_, text="🔍", bg=UI["card"], fg=UI["muted"]).pack(side="left")
        ttk.Entry(bar_, textvariable=v_q).pack(side="left", fill="x", expand=True, padx=(4, 0))
        bar2_ = tk.Frame(in_, bg=UI["card"])
        bar2_.pack(fill="x", pady=(0, 4))
        cols_ = ("Firewall", "IP", "Type", "Group")
        wrap_ = tk.Frame(in_, bg=UI["card"])
        wrap_.pack(fill="both", expand=True)
        tv_ = ttk.Treeview(wrap_, columns=cols_, show="headings", selectmode="extended", height=8)
        for c_, w_ in zip(cols_, (150, 95, 95, 95)):
            tv_.heading(c_, text=c_)
            tv_.column(c_, width=w_, anchor="w")
        make_sortable(tv_, cols_)
        sb_ = ttk.Scrollbar(wrap_, orient="vertical", command=tv_.yview)
        tv_.configure(yscrollcommand=sb_.set)
        sb_.pack(side="right", fill="y")
        tv_.pack(side="left", fill="both", expand=True)
        v_cnt = tk.StringVar(value="")
        v_vendor, v_dcdr = tk.StringVar(value="All vendors"), tk.StringVar(value="DC + DR + other")
        bar3_ = tk.Frame(in_, bg=UI["card"])
        bar3_.pack(fill="x", pady=(0, 4), before=bar2_)
        cb_vendor = ttk.Combobox(bar3_, textvariable=v_vendor, state="readonly", width=16, values=["All vendors"])
        cb_vendor.pack(side="left")
        ttk.Combobox(bar3_, textvariable=v_dcdr, state="readonly", width=15, values=["DC + DR + other", "DC", "DR", "Unclassified"]).pack(side="left", padx=4)
        ttk.Button(bar2_, text="Select all", command=lambda: tv_.selection_set(tv_.get_children())).pack(side="left")
        ttk.Button(bar2_, text="Clear", command=lambda: tv_.selection_remove(tv_.selection())).pack(side="left", padx=4)
        tk.Label(bar2_, textvariable=v_cnt, bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=6)

        def _dcdr(d_):
            try:
                return _intel_module().dc_dr_of(d_["display"], _tab_for_device(d_["display"], CONFIG), d_.get("group") or "")
            except Exception:
                return "Unclassified"

        def render(*_):
            q_ = v_q.get().strip().lower()
            vsel_, dsel_ = v_vendor.get(), v_dcdr.get()
            cb_vendor.configure(values=["All vendors"] + sorted(set(d_.get("brand") or "Unknown" for d_ in as_state["devices"])))
            keep_ = set(tv_.selection())
            tv_.delete(*tv_.get_children())
            for d_ in as_state["devices"]:
                typ_ = " / ".join(x for x in (d_.get("brand"), d_.get("type")) if x)
                grp_ = d_.get("group") or (("parent: " + d_["parent"]) if d_.get("parent") else "")
                hay_ = " ".join((d_["display"], d_["tree"], d_.get("ip", ""), typ_, grp_)).lower()
                if q_ and q_ not in hay_:
                    continue
                if vsel_ != "All vendors" and (d_.get("brand") or "Unknown") != vsel_:
                    continue
                if dsel_ != "DC + DR + other" and _dcdr(d_) != dsel_:
                    continue
                tv_.insert("", "end", iid=d_["tree"], values=(d_["display"], d_.get("ip", ""), typ_ or "—", grp_ or "—"))
            sel_ = [i for i in keep_ if tv_.exists(i)]
            if sel_:
                tv_.selection_set(sel_)
            count()

        def count(_e=None):
            n_s, n_a = len(tv_.selection()), len(tv_.get_children())
            v_cnt.set(("%d of %d selected" % (n_s, n_a)) if n_a else "No firewalls — connect first")
            if on_change:
                on_change()

        def selected():
            ids_ = set(tv_.selection())
            return [d_ for d_ in as_state["devices"] if d_["tree"] in ids_]

        v_q.trace_add("write", render)
        v_vendor.trace_add("write", render)
        v_dcdr.trace_add("write", render)
        tv_.bind("<<TreeviewSelect>>", count)
        return {"card": card_, "inner": in_, "tree": tv_, "render": render, "selected": selected}

    def _progress_row(parent):
        fr_ = tk.Frame(parent, bg=UI["card"])
        fr_.pack(fill="x", pady=(6, 0))
        pb_ = ttk.Progressbar(fr_, mode="determinate", maximum=100)
        pb_.pack(fill="x")
        v_ = tk.StringVar(value="")
        tk.Label(fr_, textvariable=v_, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8), anchor="w").pack(fill="x")

        def upd(i, n, t):
            pb_["value"] = (100.0 * i / n) if n else 0
            v_.set(("%s  (%d/%d)" % (t, i, n)) if n else t)
        return upd

    def _ask_remarks(title, need):
        from tkinter import simpledialog
        txt_ = simpledialog.askstring(title, ("Reviewer remarks (required):" if need else "Reviewer remarks (optional):"), parent=root)
        if txt_ is None:
            return None
        if need and not txt_.strip():
            messagebox.showwarning(title, "Remarks are required when rejecting.")
            return None
        return txt_.strip()

    def _review_selected(items, status, after):
        if not items:
            toast("Nothing selected", "Select one or more rows first.", "warn")
            return
        if not _require_role(("Admin", "Analyst"), "Review recommendations"):
            return
        rem_ = _ask_remarks("%s %d item(s)" % (status, len(items)), status == "Rejected")
        if rem_ is None:
            return
        who_ = _ov_user()
        if not who_:
            messagebox.showwarning("Reviewer", "Set the Operator User ID on Run Audit (or sign in) first.")
            return
        store_, trail_ = _rv_store()
        try:
            store_.decide(items, status, rem_, who_, trail_)
        except ValueError as e_:
            messagebox.showwarning("Review", str(e_))
            return
        record_system_event(who_, get_user_role(who_), "Feature", "REVIEW_" + status.upper().replace(" ", "_"), "SUCCESS",
                            "%d item(s)" % len(items))
        after()
        toast("Marked %s" % status, "%d item(s) by %s. Recorded in the audit trail." % (len(items), who_), "ok")

    def _sim_name(name_):
        return ("SIMULATED_" + name_) if run_mode["mode"] == "mock" and not name_.startswith("SIMULATED_") else name_

    def _sim_label_files(std_):
        """Offline mode: files 'downloaded' from the simulator are renamed SIMULATED_* (never passed off as AlgoSec originals)."""
        if run_mode["mode"] != "mock":
            return std_
        for v_ in (std_ or {}).values():
            for f_ in v_.get("files") or []:
                p_ = f_.get("file")
                if p_ and os.path.isfile(p_) and not os.path.basename(p_).startswith("SIMULATED_"):
                    np_ = os.path.join(os.path.dirname(p_), _sim_name(os.path.basename(p_)))
                    os.replace(p_, np_)
                    f_["file"] = np_
                    f_["status"] = "SIMULATED ALGOSEC REPORT (offline development - not produced by an AlgoSec server)"
        return std_

    def _sim_rename_outputs(paths_):
        """Offline mode: audit outputs built from simulated AlgoSec changes are renamed SIMULATED_* + README."""
        if run_mode["mode"] != "mock":
            return list(paths_)
        out_ = []
        for p_ in paths_:
            if p_ and os.path.isfile(p_) and not os.path.basename(p_).startswith("SIMULATED_"):
                np_ = os.path.join(os.path.dirname(p_), _sim_name(os.path.basename(p_)))
                os.replace(p_, np_)
                out_.append(np_)
            else:
                out_.append(p_)
        if out_:
            with open(os.path.join(os.path.dirname(out_[0]), "SIMULATED_DATA_README.txt"), "w", encoding="utf-8") as f_:
                f_.write("OFFLINE DEVELOPMENT MODE - SIMULATED ALGOSEC DATA\n\nThe change reports audited here came from the PolicyPulse "
                         "AlgoSec simulator, not from a real AlgoSec server or Bank firewall.\nDo not use these results for real PIR "
                         "decisions or RFCs.\n")
        return out_

    # data provenance (same values as fwaudit_ops; kept here so no page needs an extra module just for labels)
    PROV_SIMULATED, PROV_IMPORTED, PROV_LIVE = "SIMULATED DATA", "IMPORTED DATA", "LIVE ALGOSEC DATA"

    def _prov_label(parts):
        ps_ = sorted(set(p_ for p_ in parts if p_))
        return "" if not ps_ else (ps_[0] if len(ps_) == 1 else "MIXED SOURCES: " + " + ".join(ps_))

    def _prov_prefix(label):
        if not label:
            return ""
        if label.startswith("MIXED"):
            return "MIXED_SOURCES_"
        return {PROV_IMPORTED: "UPLOADED_FILE_", PROV_SIMULATED: "SIMULATED_", PROV_LIVE: ""}.get(label, "")

    def _mode_provenance():
        return PROV_SIMULATED if run_mode["mode"] == "mock" else PROV_LIVE

    def _save_path(default_name, prefix=None):
        """prefix=None: data from the active AlgoSec provider (SIMULATED_ in offline mode).
        prefix='UPLOADED_FILE_' / 'MIXED_SOURCES_' / '': name chosen from the data's own provenance."""
        if prefix is None:
            default_name = _sim_name(default_name)
        elif prefix and not default_name.startswith(prefix):
            default_name = prefix + default_name
        d_ = _rv_paths()["exports"]
        os.makedirs(d_, exist_ok=True)
        return filedialog.asksaveasfilename(initialdir=d_, initialfile=default_name, defaultextension=".xlsx",
                                            filetypes=[("Excel workbook", "*.xlsx")])

    def _stamp():
        return datetime.datetime.now().strftime("%Y-%m-%d_%H%M")

    # --------------------------------------------------- AlgoSec Optimization
    p_ao = pages["aopt"]
    ao_state = {"raw": collections.OrderedDict(), "findings": [], "summaries": [], "shown": []}
    ao_banner = _conn_banner(p_ao)
    ao_kpi = _kpi_strip(p_ao, [("fw", "FIREWALLS ANALYSED", UI["primary"]), ("find", "FINDINGS", UI["ink"]),
                               ("unused", "UNUSED / LOW-HIT RULES", UI["bad"]), ("shadow", "SHADOWED / REDUNDANT", UI["warn"]),
                               ("cons", "CONSOLIDATION", UI["primary"]), ("na", "NOT AVAILABLE", UI["muted"])])
    ao_pw = ttk.PanedWindow(p_ao, orient="horizontal")
    ao_pw.pack(fill="both", expand=True)
    ao_left = tk.Frame(ao_pw, bg=UI["bg"])
    ao_right = tk.Frame(ao_pw, bg=UI["bg"])
    ao_pw.add(ao_left, weight=1)
    ao_pw.add(ao_right, weight=3)
    ao_pick = _fw_picker(ao_left)
    ao_pick["card"].pack(fill="both", expand=True, padx=(0, 6))
    ao_run_btn = ttk.Button(ao_pick["inner"], text="▶  Retrieve optimization", style="DXC.TButton")
    ao_run_btn.pack(fill="x", pady=(6, 0))
    ao_prog = _progress_row(ao_pick["inner"])

    ao_vpw = ttk.PanedWindow(ao_right, orient="vertical")
    ao_vpw.pack(fill="both", expand=True)
    ao_res_card, ao_res_in = make_card(ao_vpw, "2  Optimization results")
    ao_det_card, ao_det_in = make_card(ao_vpw, "3  Finding detail")
    ao_vpw.add(ao_res_card, weight=3)
    ao_vpw.add(ao_det_card, weight=1)
    ao_fbar = tk.Frame(ao_res_in, bg=UI["card"])
    ao_fbar.pack(fill="x", pady=(0, 6))
    v_ao_cat = tk.StringVar(value="All categories")
    tk.Label(ao_fbar, text="Category", bg=UI["card"], font=("Segoe UI", 8, "bold")).pack(side="left")
    ao_cat_cb = ttk.Combobox(ao_fbar, textvariable=v_ao_cat, state="readonly", width=26, values=["All categories"])
    ao_cat_cb.pack(side="left", padx=(4, 10))
    v_ao_q = tk.StringVar()
    tk.Label(ao_fbar, text="🔍", bg=UI["card"], fg=UI["muted"]).pack(side="left")
    ttk.Entry(ao_fbar, textvariable=v_ao_q).pack(side="left", fill="x", expand=True, padx=(4, 0))
    ao_abar = tk.Frame(ao_res_in, bg=UI["card"])
    ao_abar.pack(fill="x", pady=(0, 6))
    tk.Label(ao_abar, text="Review selected:", bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 4))
    for txt_, st_ in (("✓ Approve", "Approved"), ("✗ Reject", "Rejected"), ("↺ Pending", "Pending Review")):
        ttk.Button(ao_abar, text=txt_, command=lambda s_=st_: _review_selected(_ao_sel_items(), s_, _ao_render)).pack(side="left", padx=2)
    ao_exp_c = ttk.Button(ao_abar, text="⬇ PolicyPulse report", style="DXC.TButton", state="disabled")
    ao_exp_c.pack(side="right")
    ao_exp_s = ttk.Button(ao_abar, text="⬇ AlgoSec standard", state="disabled")
    ao_exp_s.pack(side="right", padx=4)
    ao_cols = ("Firewall", "Category", "Rule No.", "Rule", "Hits", "Last Hit", "Recommendation", "Review")
    ao_wrap = tk.Frame(ao_res_in, bg=UI["card"])
    ao_wrap.pack(fill="both", expand=True)
    ao_tree = ttk.Treeview(ao_wrap, columns=ao_cols, show="headings", selectmode="extended")
    for c_, w_ in zip(ao_cols, (120, 150, 60, 150, 60, 110, 280, 100)):
        ao_tree.heading(c_, text=c_)
        ao_tree.column(c_, width=w_, anchor="center" if c_ in ("Rule No.", "Hits", "Review") else "w")
    make_sortable(ao_tree, ao_cols)
    for tg_, bg_ in (("Approved", UI["ok_soft"]), ("Rejected", UI["bad_soft"]), ("hot", "#FFF1F1")):
        ao_tree.tag_configure(tg_, background=bg_)
    ao_sb = ttk.Scrollbar(ao_wrap, orient="vertical", command=ao_tree.yview)
    ao_tree.configure(yscrollcommand=ao_sb.set)
    ao_sb.pack(side="right", fill="y")
    ao_tree.pack(side="left", fill="both", expand=True)
    ao_det = tk.Text(ao_det_in, height=6, wrap="word", bg=UI["card"], fg=UI["text"], relief="flat", font=("Segoe UI", 9))
    ao_det.pack(fill="both", expand=True)
    ao_det.tag_configure("h", font=("Segoe UI", 9, "bold"), foreground=UI["ink"])

    def _ao_render(*_):
        cat_, q_ = v_ao_cat.get(), v_ao_q.get().strip().lower()
        ao_tree.delete(*ao_tree.get_children())
        ao_state["shown"] = []
        for i_, f_ in enumerate(ao_state["findings"]):
            if cat_ not in ("", "All categories") and f_["category"] != cat_:
                continue
            if q_ and q_ not in " ".join(str(x) for x in (f_["firewall"], f_["rule_id"], f_["rule_name"], f_.get("object", ""),
                                                          " ".join(f_["source"]), " ".join(f_["destination"]), " ".join(f_["service"]),
                                                          f_["recommendation"])).lower():
                continue
            tg_ = (f_["review_status"],) if f_["review_status"] in ("Approved", "Rejected") else (
                ("hot",) if f_["category"] in ("Unused Rules", "Covered / Shadowed") else ())
            ao_tree.insert("", "end", iid=str(i_), tags=tg_, values=(
                f_["firewall"], f_["category"], f_["rule_num"], f_["rule_name"] or f_.get("object", ""),
                "" if f_["hits"] is None else f_["hits"], f_["last_hit"], f_["recommendation"], f_["review_status"]))
            ao_state["shown"].append(i_)
        fs_ = ao_state["findings"]
        ao_kpi["fw"].set(str(len(ao_state["summaries"])))
        ao_kpi["find"].set(str(len(fs_)))
        ao_kpi["unused"].set(str(sum(1 for f_ in fs_ if f_["category"] in ("Unused Rules", "Low-Hit Rules"))))
        ao_kpi["shadow"].set(str(sum(1 for f_ in fs_ if f_["category"] in ("Covered / Shadowed", "Redundant Special-Case"))))
        ao_kpi["cons"].set(str(sum(1 for f_ in fs_ if f_["category"] == "Consolidation Candidates")))
        ao_kpi["na"].set(str(sum(len(sm_["not_available"]) for sm_ in ao_state["summaries"])))

    def _ao_sel_items():
        return [ao_state["findings"][int(i_)] for i_ in ao_tree.selection()]

    def _ao_show(_e=None):
        sel_ = ao_tree.selection()
        ao_det.configure(state="normal")
        ao_det.delete("1.0", "end")
        if sel_:
            f_ = ao_state["findings"][int(sel_[0])]
            ao_det.insert("end", "%s  •  %s  •  rule %s %s\n" % (f_["firewall"], f_["category"], f_["rule_num"], f_["rule_name"] or f_.get("object", "")), "h")
            ao_det.insert("end", "Source: %s\nDestination: %s\nService: %s\n" % (", ".join(f_["source"]) or "—", ", ".join(f_["destination"]) or "—", ", ".join(f_["service"]) or "—"))
            ao_det.insert("end", "Recommendation: ", "h")
            ao_det.insert("end", f_["recommendation"] + "\n")
            ao_det.insert("end", "Reason: ", "h")
            ao_det.insert("end", f_["reason"] + "\n")
            ao_det.insert("end", "Review: %s%s" % (f_["review_status"], ("  —  " + f_["remarks"]) if f_["remarks"] else ""))
        ao_det.configure(state="disabled")

    ao_tree.bind("<<TreeviewSelect>>", _ao_show)
    v_ao_cat.trace_add("write", _ao_render)
    v_ao_q.trace_add("write", _ao_render)

    def _ao_run():
        cl_ = as_state.get("client")
        if cl_ is None:
            messagebox.showinfo("AlgoSec Optimization", "Connect to AlgoSec first (AlgoSec Live page).")
            return
        devs_ = ao_pick["selected"]()
        if not devs_:
            messagebox.showinfo("AlgoSec Optimization", "Select the firewall(s) to analyse in the list on the left.")
            return
        m_, T_ = _as_module(), _tight_module()
        s_ = _as_settings()

        def work(prog):
            raw_, fnd_, sms_ = collections.OrderedDict(), [], []
            for i_, d_ in enumerate(devs_):
                prog(i_, len(devs_), "Fetching %s" % d_["display"])
                data_ = m_.fetch_optimization(cl_, s_, d_, progress=_as_log)
                f_, sm_ = T_.optimization_findings(data_, s_)
                raw_[d_["display"]] = data_
                fnd_.extend(f_)
                sms_.append(sm_)
            prog(len(devs_), len(devs_), "Done")
            return raw_, fnd_, sms_

        def done(res_):
            raw_, fnd_, sms_ = res_
            store_, trail_ = _rv_store()
            store_.apply(fnd_)
            ao_state.update(raw=raw_, findings=fnd_, summaries=sms_)
            snap_ = T_.save_run_snapshot(os.path.join(_as_data_root(), "optimization", "runs"), "optimization", raw_, fnd_, _ov_user())
            for sm_ in sms_:
                trail_.add("analysis_run", _ov_user(), sm_["firewall"], "", {"kind": "optimization", "findings": sm_["findings"],
                           "by_category": sm_["by_category"], "not_available": list(sm_["not_available"]), "snapshot": snap_})
            cats_ = ["All categories"] + sorted(set(f_["category"] for f_ in fnd_))
            ao_cat_cb.configure(values=cats_)
            v_ao_cat.set("All categories")
            _ao_render()
            ao_exp_c.configure(state="normal")
            ao_exp_s.configure(state="normal")
            record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ALGOSEC_OPTIMIZATION", "SUCCESS",
                                "%d firewall(s), %d finding(s)" % (len(sms_), len(fnd_)))
            na_ = sum(len(sm_["not_available"]) for sm_ in sms_)
            toast("Optimization retrieved", "%d finding(s) for %d firewall(s).%s" % (
                len(fnd_), len(sms_), (" %d AlgoSec categor%s not available — see report." % (na_, "y" if na_ == 1 else "ies")) if na_ else ""),
                "warn" if na_ else "ok")
        _pg_run("aopt", work, done, "Retrieving optimization for %d firewall(s)…" % len(devs_), ao_prog)

    def _ao_export_custom():
        p_ = _save_path("PolicyPulse_AlgoSec_Optimization_%s.xlsx" % _stamp())
        if not p_:
            return
        T_ = _tight_module()
        store_, trail_ = _rv_store()
        T_.write_optimization_custom(ao_state["findings"], ao_state["summaries"], p_, _ov_user(), trail_)
        toast("PolicyPulse report saved", os.path.basename(p_), "ok", action=("Open report", lambda: _open_path(p_)))

    def _ao_export_std():
        cl_ = as_state.get("client")
        m_, T_ = _as_module(), _tight_module()
        s_ = _as_settings()
        folder_ = os.path.join(_rv_paths()["exports"], _sim_name("AlgoSec_Standard_Optimization_%s" % _stamp()))
        raw_ = dict(ao_state["raw"])
        devs_ = [v_["device"] for v_ in raw_.values()]

        def work(prog):
            std_ = {}
            for i_, d_ in enumerate(devs_):
                prog(i_, len(devs_), "AlgoSec files for %s" % d_["display"])
                if cl_ is not None:
                    std_[d_["display"]] = m_.download_standard(cl_, s_, d_, folder_, m_.STANDARD_OPT_PAGES, progress=_as_log)
            os.makedirs(folder_, exist_ok=True)
            _sim_label_files(std_)
            T_.write_algosec_data_workbook(raw_, os.path.join(folder_, _sim_name("AlgoSec_Optimization_Data.xlsx")),
                                           "AlgoSec optimization data (as returned by AlgoSec)", std_)
            prog(len(devs_), len(devs_), "Done")
            return std_

        def done(std_):
            n_ok = sum(1 for v_ in std_.values() for f_ in v_["files"] if f_["file"])
            _rv_store()[1].add("export_standard", _ov_user(), "", "", {"folder": folder_, "algosec_files": n_ok})
            toast("AlgoSec standard output saved", "%d AlgoSec file(s) unchanged + AlgoSec data workbook.%s" % (
                n_ok, "" if cl_ is not None else " (Not connected: PDF/CSV need a connection.)"), "ok",
                action=("Open folder", lambda: _open_path(folder_)))
        _pg_run("aopt", work, done, "Downloading AlgoSec standard output…", ao_prog)

    ao_run_btn.configure(command=_ao_run)
    ao_exp_c.configure(command=_ao_export_custom)
    ao_exp_s.configure(command=_ao_export_std)

    def _ao_conn_changed():
        ao_banner()
        ao_pick["render"]()

    as_state["listeners"].append(_ao_conn_changed)

    # ---------------------------------------------------------- Rule Tightening
    p_rt = pages["tight"]
    rt_state = {"raw": collections.OrderedDict(), "results": [], "summaries": [], "imported": None, "import_name": ""}
    rt_banner = _conn_banner(p_rt)
    rt_kpi = _kpi_strip(p_rt, [("fws", "FIREWALLS ANALYZED", "#7C3AED"), ("rules", "RULES ANALYZED", UI["primary"]),
                               ("prop", "RULES WITH RECOMMENDATIONS", UI["warn"]), ("src", "SOURCE IPs TO REMOVE", UI["bad"]),
                               ("dst", "DESTINATION IPs TO REMOVE", UI["bad"]), ("svc", "SERVICE PORTS TO REMOVE", UI["bad"]),
                               ("insuf", "RULES WITH INSUFFICIENT DATA", UI["muted"])])
    rt_pw = ttk.PanedWindow(p_rt, orient="horizontal")
    rt_pw.pack(fill="both", expand=True)
    rt_left = tk.Frame(rt_pw, bg=UI["bg"])
    rt_right = tk.Frame(rt_pw, bg=UI["bg"])
    rt_pw.add(rt_left, weight=1)
    rt_pw.add(rt_right, weight=3)
    rt_pick = _fw_picker(rt_left)
    rt_pick["card"].pack(fill="both", expand=True, padx=(0, 6))
    rt_opts = tk.Frame(rt_pick["inner"], bg=UI["card"])
    rt_opts.pack(fill="x", pady=(6, 0))
    v_rt_min = tk.StringVar(value=str(as_cfg.get("min_log_days", 30)))
    try:       # the one freshness threshold: algosec.max_analysis_age_hours, default from fwaudit_tightening
        _age_default = _tight_module().freshness_threshold_hours(as_cfg)
    except Exception:
        _age_default = as_cfg.get("max_analysis_age_hours") or ""
    v_rt_age = tk.StringVar(value=("%g" % _age_default) if isinstance(_age_default, (int, float)) else str(_age_default))
    tk.Label(rt_opts, text="Min log days", bg=UI["card"], font=("Segoe UI", 8, "bold")).pack(side="left")
    ttk.Spinbox(rt_opts, from_=7, to=365, textvariable=v_rt_min, width=5).pack(side="left", padx=(4, 10))
    tk.Label(rt_opts, text="Max analysis age (h)", bg=UI["card"], font=("Segoe UI", 8, "bold")).pack(side="left")
    ttk.Spinbox(rt_opts, from_=1, to=720, textvariable=v_rt_age, width=4).pack(side="left", padx=4)
    rt_run_btn = ttk.Button(rt_pick["inner"], text="▶  Analyze rules", style="DXC.TButton")
    rt_run_btn.pack(fill="x", pady=(6, 0))
    rt_imp_row = tk.Frame(rt_pick["inner"], bg=UI["card"])
    rt_imp_row.pack(fill="x", pady=(4, 0))
    rt_imp_btn = ttk.Button(rt_imp_row, text="Import usage CSV…")
    rt_imp_btn.pack(side="left")
    ttk.Button(rt_imp_row, text="Template", command=lambda: _rt_template()).pack(side="left", padx=4)
    v_rt_imp = tk.StringVar(value="")
    tk.Label(rt_pick["inner"], textvariable=v_rt_imp, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8), anchor="w",
             wraplength=_px(300), justify="left").pack(fill="x")
    rt_prog = _progress_row(rt_pick["inner"])

    rt_vpw = ttk.PanedWindow(rt_right, orient="vertical")
    rt_vpw.pack(fill="both", expand=True)
    rt_res_card, rt_res_in = make_card(rt_vpw, "2  Rule-level analysis")
    rt_det_card, rt_det_in = make_card(rt_vpw, "3  Original vs proposed rule")
    rt_vpw.add(rt_res_card, weight=2)
    rt_vpw.add(rt_det_card, weight=3)
    rt_fbar = tk.Frame(rt_res_in, bg=UI["card"])
    rt_fbar.pack(fill="x", pady=(0, 6))
    RT_VIEWS = ["All rules", "CHANGE REQUIRED (retain used values)", "STALE ANALYSIS (refresh required)", "Tightening proposals", "Zero-hit rules", "Mixed used/unused source", "Mixed used/unused destination",
                "Mixed used/unused service", "Insufficient / stale data", "No per-object data", "Inconsistent - review",
                "Pending Review", "Approved", "Rejected"]
    v_rt_view = tk.StringVar(value="All rules")
    tk.Label(rt_fbar, text="Show", bg=UI["card"], font=("Segoe UI", 8, "bold")).pack(side="left")
    ttk.Combobox(rt_fbar, textvariable=v_rt_view, state="readonly", width=28, values=RT_VIEWS).pack(side="left", padx=(4, 10))
    v_rt_q = tk.StringVar()
    tk.Label(rt_fbar, text="🔍", bg=UI["card"], fg=UI["muted"]).pack(side="left")
    ttk.Entry(rt_fbar, textvariable=v_rt_q).pack(side="left", fill="x", expand=True, padx=(4, 0))
    rt_f2 = tk.Frame(rt_res_in, bg=UI["card"])
    rt_f2.pack(fill="x", pady=(0, 6))
    rtf = {"fw": tk.StringVar(value="All firewalls"), "vendor": tk.StringVar(value="All vendors"),
           "valid": tk.StringVar(value="Any data validity"), "rule": tk.StringVar(), "src": tk.StringVar(), "dst": tk.StringVar(),
           "svc": tk.StringVar()}
    rt_fw_cb = ttk.Combobox(rt_f2, textvariable=rtf["fw"], state="readonly", width=18, values=["All firewalls"])
    rt_fw_cb.pack(side="left")
    rt_ven_cb = ttk.Combobox(rt_f2, textvariable=rtf["vendor"], state="readonly", width=14, values=["All vendors"])
    rt_ven_cb.pack(side="left", padx=3)
    rt_val_cb = ttk.Combobox(rt_f2, textvariable=rtf["valid"], state="readonly", width=24, values=["Any data validity"])
    rt_val_cb.pack(side="left")
    rt_f3 = tk.Frame(rt_res_in, bg=UI["card"])
    rt_f3.pack(fill="x", pady=(0, 6), after=rt_f2)
    for k_, lab_ in (("rule", "Rule name / ID"), ("src", "Source IP"), ("dst", "Destination IP"), ("svc", "Service / port")):
        tk.Label(rt_f3, text=lab_, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8)).pack(side="left", padx=(0 if k_ == "rule" else 8, 2))
        ttk.Entry(rt_f3, textvariable=rtf[k_], width=8).pack(side="left", fill="x", expand=True)
    rt_abar = tk.Frame(rt_res_in, bg=UI["card"])
    rt_abar.pack(fill="x", pady=(0, 6))
    tk.Label(rt_abar, text="Review selected:", bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 4))
    for txt_, st_ in (("✓ Approve", "Approved"), ("✗ Reject", "Rejected"), ("↺ Pending", "Pending Review")):
        ttk.Button(rt_abar, text=txt_, command=lambda s_=st_: _review_selected(_rt_sel_items(), s_, _rt_render)).pack(side="left", padx=2)
    rt_exp_c = ttk.Button(rt_abar, text="⬇ PolicyPulse report", style="DXC.TButton", state="disabled")
    rt_exp_c.pack(side="right")
    rt_exp_s = ttk.Button(rt_abar, text="⬇ AlgoSec standard", state="disabled")
    rt_exp_s.pack(side="right", padx=4)
    rt_cols = ("Firewall", "Vendor", "Rule No.", "Rule", "Hits", "Last Hit", "Recommendation Category", "−Src", "−Dst", "−Svc",
               "Data Validity", "Evidence", "Review")
    rt_wrap = tk.Frame(rt_res_in, bg=UI["card"])
    rt_wrap.pack(fill="both", expand=True)
    rt_tree = ttk.Treeview(rt_wrap, columns=rt_cols, show="headings", selectmode="extended")
    for c_, w_ in zip(rt_cols, (115, 80, 55, 160, 60, 110, 190, 40, 40, 40, 150, 170, 95)):
        rt_tree.heading(c_, text=c_)
        rt_tree.column(c_, width=w_, anchor="w" if c_ in ("Firewall", "Vendor", "Rule", "Last Hit", "Recommendation Category", "Data Validity", "Evidence") else "center")
    make_sortable(rt_tree, rt_cols)
    for tg_, bg_ in (("tight", UI["warn_soft"]), ("zero", UI["bad_soft"]), ("Approved", UI["ok_soft"]), ("Rejected", "#F3F4F6")):
        rt_tree.tag_configure(tg_, background=bg_)
    rt_sb = ttk.Scrollbar(rt_wrap, orient="vertical", command=rt_tree.yview)
    rt_tree.configure(yscrollcommand=rt_sb.set)
    rt_sb.pack(side="right", fill="y")
    rt_tree.pack(side="left", fill="both", expand=True)

    rt_cmp = tk.Frame(rt_det_in, bg=UI["card"])
    rt_cmp.pack(fill="both", expand=True)
    rt_cmp.columnconfigure(0, weight=5)
    rt_cmp.columnconfigure(1, weight=3)
    rt_grid = tk.Frame(rt_cmp, bg=UI["card"])
    rt_grid.grid(row=0, column=0, sticky="nsew")
    for c_ in (1, 2, 3):
        rt_grid.columnconfigure(c_, weight=1, uniform="cmp")
    rt_obj_wrap = tk.Frame(rt_cmp, bg=UI["card"])
    rt_obj_wrap.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
    rt_cmp.rowconfigure(0, weight=1)
    rt_obj_cols = ("Field", "Object", "Hits", "Usage", "Proposed Action")
    rt_obj = ttk.Treeview(rt_obj_wrap, columns=rt_obj_cols, show="headings", height=5)
    for c_, w_ in zip(rt_obj_cols, (55, 120, 45, 85, 130)):
        rt_obj.heading(c_, text=c_)
        rt_obj.column(c_, width=w_, anchor="center" if c_ == "Hits" else "w")
    rt_obj.tag_configure("zero", background=UI["bad_soft"], foreground=UI["bad"])
    rt_obj.tag_configure("part", background=UI["warn_soft"])
    rt_obj.pack(fill="both", expand=True)

    def _rt_match(r_, view_):
        if view_.startswith("CHANGE REQUIRED"):
            return r_.get("opt_status") == "CHANGE REQUIRED"
        if view_.startswith("STALE ANALYSIS"):
            return str(r_.get("opt_status") or "").startswith("STALE ANALYSIS")
        if view_ == "Tightening proposals":
            return r_["kind"] == _tight_module().KIND_TIGHTEN
        if view_ == "Zero-hit rules":
            return r_["kind"] == _tight_module().KIND_ZERO_RULE
        if view_.startswith("Mixed used/unused "):
            return r_["mixed"].get({"source": "Source", "destination": "Destination", "service": "Service"}[view_.split()[-1]])
        if view_ == "Insufficient / stale data":
            return r_["kind"] == _tight_module().KIND_INSUFF
        if view_ == "No per-object data":
            return r_["kind"] == _tight_module().KIND_NO_DATA
        if view_ == "Inconsistent - review":
            return r_["kind"] == _tight_module().KIND_INCONS
        if view_ in ("Pending Review", "Approved", "Rejected"):
            return r_["review_status"] == view_
        return True

    def _rt_render(*_):
        view_, q_ = v_rt_view.get(), v_rt_q.get().strip().lower()
        sel_keep = set(rt_tree.selection())
        rt_tree.delete(*rt_tree.get_children())
        if not rt_state["results"]:
            for k_ in rt_kpi:
                rt_kpi[k_].set("—")
            return
        T_ = _tight_module()
        rs_ = rt_state["results"]
        rt_fw_cb.configure(values=["All firewalls"] + sorted(set(r_["firewall"] for r_ in rs_)))
        rt_ven_cb.configure(values=["All vendors"] + sorted(set(r_.get("vendor") or "Not available" for r_ in rs_)))
        rt_val_cb.configure(values=["Any data validity"] + sorted(set(r_.get("validity") or "Not available" for r_ in rs_)))
        f_fw, f_ven, f_val = rtf["fw"].get(), rtf["vendor"].get(), rtf["valid"].get()
        f_rule, f_src, f_dst, f_svc = (rtf[k_].get().strip().lower() for k_ in ("rule", "src", "dst", "svc"))
        for i_, r_ in enumerate(rs_):
            if not _rt_match(r_, view_):
                continue
            if f_fw != "All firewalls" and r_["firewall"] != f_fw:
                continue
            if f_ven != "All vendors" and (r_.get("vendor") or "Not available") != f_ven:
                continue
            if f_val != "Any data validity" and (r_.get("validity") or "Not available") != f_val:
                continue
            if f_rule and f_rule not in ("%s %s %s" % (r_["rule_id"], r_["rule_name"], r_["rule_num"])).lower():
                continue
            if f_src and f_src not in " ".join(r_["original"]["Source"]).lower():
                continue
            if f_dst and f_dst not in " ".join(r_["original"]["Destination"]).lower():
                continue
            if f_svc and f_svc not in " ".join(r_["original"]["Service"] + [o_["display"] + " " + " ".join(o_["used"] + o_["unused"])
                                                                          for o_ in r_["objects"] if o_["field"] == "Service"]).lower():
                continue
            if q_ and q_ not in " ".join([r_["firewall"], r_["rule_id"], r_["rule_name"], r_["kind"]] +
                                         sum((r_["original"][f] for f in T_.FIELDS), [])).lower():
                continue
            tg_ = (r_["review_status"],) if r_["review_status"] in ("Approved", "Rejected") else (
                ("tight",) if r_["kind"] == T_.KIND_TIGHTEN else (("zero",) if r_["kind"] == T_.KIND_ZERO_RULE else ()))
            rt_tree.insert("", "end", iid=str(i_), tags=tg_, values=(
                r_["firewall"], r_.get("vendor", ""), r_["rule_num"], r_["rule_name"], "N/A" if r_["hits"] is None else r_["hits"],
                r_["last_hit"] or "N/A", r_["kind"],
                len(r_["removed"]["Source"]) or "", len(r_["removed"]["Destination"]) or "", len(r_["removed"]["Service"]) or "",
                r_.get("validity", ""), r_.get("evidence_class", ""), r_["review_status"]))
        keep_ = [i_ for i_ in sel_keep if rt_tree.exists(i_)]
        if keep_:
            rt_tree.selection_set(keep_)
        rt_kpi["fws"].set(str(len(rt_state["summaries"])))
        rt_kpi["rules"].set(str(len(rs_)))
        rt_kpi["prop"].set(str(sum(1 for r_ in rs_ if r_["kind"] == T_.KIND_TIGHTEN)))
        for k_, f_ in (("src", "Source"), ("dst", "Destination"), ("svc", "Service")):
            rt_kpi[k_].set(str(sum(len(r_["removed"][f_]) for r_ in rs_)))
        rt_kpi["insuf"].set(str(sum(1 for r_ in rs_ if r_["kind"] in (T_.KIND_INSUFF, T_.KIND_NO_DATA, T_.KIND_INCONS))))

    def _rt_sel_items():
        return [rt_state["results"][int(i_)] for i_ in rt_tree.selection()]

    def _rt_show(_e=None):
        for w_ in rt_grid.winfo_children():
            w_.destroy()
        rt_obj.delete(*rt_obj.get_children())
        sel_ = rt_tree.selection()
        if not sel_:
            tk.Label(rt_grid, text="Select a rule to compare the original and proposed rule.", bg=UI["card"], fg=UI["muted"]).grid(row=0, column=0, sticky="w")
            return
        r_ = rt_state["results"][int(sel_[0])]
        T_ = _tight_module()
        rt_cmp.update_idletasks()
        gw_ = int(rt_cmp.winfo_width() * 5 / 8) or _px(560)          # grid column = 5/8 of the detail width
        wl_ = max(_px(90), (gw_ - _px(95)) // 3 - _px(14))           # minus the 'Field' column, 3 value columns
        rt_state["wl"] = wl_
        tk.Label(rt_grid, text="%s  •  rule %s  %s" % (r_["firewall"], r_["rule_num"] or "", r_["rule_name"]), bg=UI["card"], fg=UI["ink"],
                 font=("Segoe UI", 10, "bold"), anchor="w").grid(row=0, column=0, columnspan=4, sticky="w")
        opt_ = r_.get("opt_status") or "—"
        stale_ = opt_.startswith("STALE ANALYSIS")
        tk.Label(rt_grid, text="Optimization status: %s%s" % (opt_, ("     ⚠ " + T_.STALE_WARNING) if stale_ else ""),
                 bg=UI["bad_soft"] if stale_ else UI["card"],
                 fg={"CHANGE REQUIRED": UI["warn"], "NO OPTIMIZATION": UI["ok"]}.get(
                     opt_, UI["bad"] if (opt_.startswith("ZERO") or stale_) else UI["muted"]),
                 font=("Segoe UI", 9, "bold"), anchor="w", wraplength=max(_px(300), gw_ - _px(10)), justify="left").grid(
            row=1, column=0, columnspan=4, sticky="w")
        tk.Label(rt_grid, text="%s  •  %s  •  data: %s  •  evidence: %s  •  hits: %s  •  last hit: %s  •  %s" % (
            r_.get("vendor", ""), r_["kind"], r_.get("validity", "—"), r_.get("evidence_class", "—"), "not available" if r_["hits"] is None else r_["hits"],
            r_["last_hit"] or "not available", r_["review_status"]),
            bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8, "bold"), anchor="w").grid(row=2, column=0, columnspan=4, sticky="w", pady=(0, 4))
        for ci_, h_ in enumerate(("", "Original", "Proposed (used – retain)", "Change required")):
            tk.Label(rt_grid, text=h_, bg=UI["na_soft"], fg=UI["text"], font=("Segoe UI", 8, "bold"), anchor="w", padx=6, pady=2).grid(
                row=3, column=ci_, sticky="ew", padx=1)
        chg_ = r_.get("changes") or {}
        for ri_, f_ in enumerate(T_.FIELDS, 4):
            c_ = chg_.get(f_) or {"status": "—", "retain": [], "cell": "—", "note": ""}
            is_chg_ = c_["status"] == "CHANGE REQUIRED"
            tk.Label(rt_grid, text=f_, bg=UI["card"], fg=UI["ink"], font=("Segoe UI", 9, "bold"), anchor="nw", padx=6).grid(row=ri_, column=0, sticky="nw")
            tk.Label(rt_grid, text="\n".join(r_["original"][f_]) or "—", bg=UI["card"], fg=UI["text"], anchor="nw", justify="left",
                     wraplength=wl_, padx=6).grid(row=ri_, column=1, sticky="nw", pady=1)
            # retained (used) values for a partially used component; NO OPTIMIZATION / INSUFFICIENT DATA otherwise
            tk.Label(rt_grid, text="\n".join(c_["retain"]) if is_chg_ else c_["cell"],
                     bg=UI["ok_soft"] if is_chg_ else (UI["card"] if c_["status"] == "NO OPTIMIZATION" else UI["na_soft"]),
                     fg=UI["ok"] if is_chg_ else (UI["text"] if c_["status"] == "NO OPTIMIZATION" else UI["muted"]),
                     font=("Segoe UI", 9, "bold") if is_chg_ else ("Segoe UI", 9), anchor="nw", justify="left",
                     wraplength=wl_, padx=6).grid(row=ri_, column=2, sticky="nw", pady=1)
            tk.Label(rt_grid, text=c_["status"] + (("\n" + c_["note"]) if c_.get("note") else ""),
                     bg=UI["warn_soft"] if is_chg_ else UI["card"], fg=UI["text"] if is_chg_ else UI["muted"],
                     font=("Segoe UI", 8, "bold") if is_chg_ else ("Segoe UI", 8), anchor="nw", justify="left",
                     wraplength=wl_, padx=6).grid(row=ri_, column=3, sticky="nw", pady=1)
        w_ = r_.get("window") or {}
        recs_ = ["%s: %s" % (f_, x_) for f_ in T_.FIELDS for x_ in (r_.get("algosec_recs") or {}).get(f_, [])]
        try:
            age_txt_, fr_txt_ = T_.freshness_text(r_)
        except Exception:
            age_txt_, fr_txt_ = "—", "—"
        tk.Label(rt_grid, text="Recommendation: %s\nEvidence: %s\nEvidence status: %s\nAnalysis: %s  •  timestamp %s  •  data age %s"
                               "\nAnalysis coverage: %s\nAnalysis period: %s%s" % (
            r_.get("opt_recommendation") or r_["recommendation"], r_.get("opt_evidence") or (r_["data_basis"] or "—"),
            r_.get("evidence_status") or "—", fr_txt_, r_.get("analysis_timestamp") or "not available", age_txt_,
            r_.get("coverage") or "—", r_.get("analysis_period") or "—",
            ("\nAlgoSec recommended objects: " + "  |  ".join(recs_)) if recs_ else ""),
            bg=UI["card"], fg=UI["text"], anchor="w", justify="left", wraplength=max(_px(200), int(gw_ * 0.9) - _px(20)), font=("Segoe UI", 8)).grid(
            row=7, column=0, columnspan=4, sticky="w", pady=(6, 0))
        for o_ in r_["objects"]:
            tg_ = ("zero",) if o_["state"] == "Zero hits" else (("part",) if o_["state"] == "Partially used" else ())
            rt_obj.insert("", "end", tags=tg_, values=(o_["field"], o_["display"], "" if o_["hits"] is None else o_["hits"], o_["state"], o_["action"]))

    rt_tree.bind("<<TreeviewSelect>>", _rt_show)

    def _rt_resized(_e=None):
        # re-wrap the comparison when the detail pane is resized
        if rt_tree.selection() and rt_state.get("_rs_job") is None:
            def _do():
                rt_state["_rs_job"] = None
                gw_ = int(rt_cmp.winfo_width() * 5 / 8)
                if abs(max(_px(90), (gw_ - _px(95)) // 3 - _px(14)) - rt_state.get("wl", 0)) > _px(12):
                    _rt_show()
            rt_state["_rs_job"] = root.after(150, _do)

    rt_cmp.bind("<Configure>", _rt_resized)

    def _init_sash(pw_, frac_):
        def _set(_e=None):
            h_ = pw_.winfo_height()
            if h_ > _px(200) and not getattr(pw_, "_sash_done", False):
                pw_._sash_done = True
                try:
                    pw_.sashpos(0, int(h_ * frac_))
                except Exception:
                    pass
        pw_.bind("<Configure>", _set, add="+")

    _init_sash(rt_vpw, 0.45)
    _init_sash(ao_vpw, 0.62)
    v_rt_view.trace_add("write", _rt_render)
    v_rt_q.trace_add("write", _rt_render)
    for v_ in rtf.values():
        v_.trace_add("write", _rt_render)

    def _rt_settings():
        s_ = _as_settings()
        try:
            s_["min_log_days"] = max(1, int(v_rt_min.get()))
            s_["max_analysis_age_hours"] = max(1.0, float(v_rt_age.get()))
        except ValueError:
            pass
        return s_

    def _rt_run():
        cl_ = as_state.get("client")
        imp_ = rt_state["imported"]
        devs_ = rt_pick["selected"]()
        if cl_ is None and not imp_:
            messagebox.showinfo("Rule Tightening", "Connect to AlgoSec (AlgoSec Live page), or import a usage CSV for offline analysis.")
            return
        if cl_ is not None and not devs_:
            messagebox.showinfo("Rule Tightening", "Select the firewall(s) to analyse in the list on the left.")
            return
        T_ = _tight_module()
        m_ = _as_module() if cl_ is not None else None
        s_ = _rt_settings()

        def work(prog):
            raw_, res_, sms_ = collections.OrderedDict(), [], []
            if cl_ is not None:
                for i_, d_ in enumerate(devs_):
                    prog(i_, len(devs_), "Rules & usage for %s" % d_["display"])
                    data_ = m_.fetch_tightening_data(cl_, s_, d_, progress=_as_log)
                    r_, sm_ = T_.analyze_tightening(data_, s_, imported=imp_)
                    raw_[d_["display"]] = data_
                    res_.extend(r_)
                    sms_.append(sm_)
            else:
                offl_ = T_.data_from_import(imp_)
                for i_, (fw_, data_) in enumerate(offl_.items()):
                    prog(i_, len(offl_), "Imported usage for %s" % fw_)
                    r_, sm_ = T_.analyze_tightening(data_, s_, imported=imp_)
                    raw_[fw_] = data_
                    res_.extend(r_)
                    sms_.append(sm_)
            prog(1, 1, "Done")
            return raw_, res_, sms_

        def done(res_):
            raw_, rs_, sms_ = res_
            store_, trail_ = _rv_store()
            store_.apply(rs_)
            rt_state.update(raw=raw_, results=rs_, summaries=sms_, provenance=_prov_label(
                ([_mode_provenance()] if cl_ is not None else []) + ([PROV_IMPORTED] if imp_ else [])))
            snap_ = T_.save_run_snapshot(os.path.join(_as_data_root(), "tightening", "runs"), "tightening", raw_, rs_, _ov_user())
            for sm_ in sms_:
                trail_.add("analysis_run", _ov_user(), sm_["firewall"], "", {
                    "kind": "rule_tightening", "rules": sm_["rules"], "by_kind": sm_["by_kind"], "snapshot": snap_,
                    "window_ok": sm_["window_objects"]["ok"], "window_problems": sm_["window_objects"]["problems"],
                    "settings": {"min_log_days": s_.get("min_log_days"), "max_analysis_age_hours": T_.freshness_threshold_hours(s_)},
                    "coverage": sm_.get("coverage")})
            for r_ in rs_:
                if r_["kind"] in (T_.KIND_TIGHTEN, T_.KIND_ZERO_RULE):
                    trail_.add("proposal", _ov_user(), r_["firewall"], r_["rule_id"], {
                        "kind": r_["kind"], "removed": r_["removed"], "narrowed": r_["narrowed"], "fingerprint": r_["fingerprint"]})
            v_rt_view.set("Tightening proposals" if any(r_["kind"] == T_.KIND_TIGHTEN for r_ in rs_) else "All rules")
            _rt_render()
            rt_exp_c.configure(state="normal")
            rt_exp_s.configure(state="normal" if cl_ is not None else "disabled")
            n_p = sum(1 for r_ in rs_ if r_["kind"] == T_.KIND_TIGHTEN)
            bad_w = [sm_["firewall"] for sm_ in sms_ if not sm_["window_objects"]["ok"]]
            record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "RULE_TIGHTENING", "SUCCESS",
                                "%d rules, %d proposals" % (len(rs_), n_p))
            n_st = sum(1 for r_ in rs_ if r_.get("opt_status") == T_.OPT_STALE)
            stale_fw = sorted(set(r_["firewall"] for r_ in rs_ if r_.get("opt_status") == T_.OPT_STALE))
            toast("Rule analysis complete", "%d rule(s): %d tightening proposal(s), %d zero-hit rule(s).%s%s" % (
                len(rs_), n_p, sum(1 for r_ in rs_ if r_["kind"] == T_.KIND_ZERO_RULE),
                (" Usage data not reliable for: %s." % ", ".join(bad_w)) if bad_w else "",
                ("\n%s: %d rule(s) on %s (threshold %s h)." % (T_.STALE_WARNING, n_st, ", ".join(stale_fw[:4]),
                                                                "%g" % T_.freshness_threshold_hours(s_))) if n_st else ""),
                "warn" if (bad_w or n_st) else "ok", ms=12000 if n_st else 9000)
        _pg_run("tight", work, done, "Analyzing rules…", rt_prog)

    def _rt_import():
        p_ = filedialog.askopenfilename(filetypes=[("CSV", "*.csv"), ("All files", "*.*")])
        if not p_:
            return
        try:
            imp_ = _tight_module().load_usage_csv(p_)
        except (ValueError, OSError) as e_:
            messagebox.showerror("Import usage", str(e_))
            return
        rt_state["imported"], rt_state["import_name"] = imp_, os.path.basename(p_)
        v_rt_imp.set("Imported: %s (%d rule(s)). Used for rules AlgoSec gives no per-object data for, or offline." % (
            os.path.basename(p_), len(imp_)))
        _rv_store()[1].add("import_usage_file", _ov_user(), "", "", {"file": p_, "rules": len(imp_)})
        toast("Usage file imported", "%d rule(s). Press Analyze rules." % len(imp_), "ok")

    def _rt_template():
        p_ = filedialog.asksaveasfilename(initialfile="PolicyPulse_Usage_Template.csv", defaultextension=".csv",
                                          filetypes=[("CSV", "*.csv")])
        if p_:
            _tight_module().write_usage_template(p_)
            toast("Template saved", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))

    def _rt_export_custom():
        label_ = rt_state.get("provenance") or _mode_provenance()
        p_ = _save_path("PolicyPulse_Rule_Tightening_%s.xlsx" % _stamp(), prefix=_prov_prefix(label_))
        if not p_:
            return
        T_ = _tight_module()
        store_, trail_ = _rv_store()
        with _provenance(label_ if label_ != _mode_provenance() else None):
            T_.write_tightening_custom(rt_state["results"], rt_state["summaries"], p_, _ov_user(), trail_)
        toast("PolicyPulse report saved", os.path.basename(p_), "ok", action=("Open report", lambda: _open_path(p_)))

    def _rt_export_std():
        cl_ = as_state.get("client")
        m_, T_ = _as_module(), _tight_module()
        s_ = _as_settings()
        folder_ = os.path.join(_rv_paths()["exports"], _sim_name("AlgoSec_Standard_Tightening_%s" % _stamp()))
        raw_ = dict(rt_state["raw"])

        def work(prog):
            std_, data_wb = {}, collections.OrderedDict()
            for i_, (fw_, d_) in enumerate(raw_.items()):
                prog(i_, len(raw_), "AlgoSec files for %s" % fw_)
                if cl_ is not None:
                    std_[fw_] = m_.download_standard(cl_, s_, d_["device"], folder_, m_.STANDARD_TIGHTEN_PAGES, kinds=("pdf",), progress=_as_log)
                cats_ = collections.OrderedDict()
                cats_["Rules"] = d_.get("rules") or []
                if d_.get("hits") is not None:
                    cats_["Rule Hit Counts"] = [{"ruleId": k_, "count": v_} for k_, v_ in d_["hits"].items()]
                if d_.get("unused") is not None:
                    cats_["Unused Rules"] = [{"ruleId": k_, "lastUseDate": v_} for k_, v_ in d_["unused"].items()]
                if d_.get("permissive") is not None:
                    cats_["Permissive Rules Analysis"] = d_["permissive"]
                data_wb[fw_] = {"categories": cats_, "errors": d_.get("errors") or {}}
            os.makedirs(folder_, exist_ok=True)
            _sim_label_files(std_)
            T_.write_algosec_data_workbook(data_wb, os.path.join(folder_, _sim_name("PolicyPulse_Export_of_AlgoSec_API_Data.xlsx")),
                                           "Raw AlgoSec API data (field names and values as returned) - exported by PolicyPulse, "
                                           "NOT an AlgoSec report. AlgoSec's own report files in this folder are unchanged.", std_)
            prog(1, 1, "Done")
            return std_

        def done(std_):
            n_ok = sum(1 for v_ in std_.values() for f_ in v_["files"] if f_["file"])
            _rv_store()[1].add("export_standard", _ov_user(), "", "", {"folder": folder_, "algosec_files": n_ok, "kind": "tightening"})
            toast("AlgoSec standard output saved", ("%d original AlgoSec report file(s), unchanged" % n_ok if n_ok else
                                                    "AlgoSec returned no report file for these firewalls")
                  + " + raw API data workbook (PolicyPulse export).", "ok" if n_ok else "warn",
                  action=("Open folder", lambda: _open_path(folder_)))
        _pg_run("tight", work, done, "Downloading AlgoSec standard output…", rt_prog)

    rt_run_btn.configure(command=_rt_run)
    rt_imp_btn.configure(command=_rt_import)
    rt_exp_c.configure(command=_rt_export_custom)
    rt_exp_s.configure(command=_rt_export_std)

    def _rt_conn_changed():
        rt_banner()
        rt_pick["render"]()

    as_state["listeners"].append(_rt_conn_changed)
    _rt_show()

    # =========================================================================
    # PHASE 1: GLOBAL FIREWALL SEARCH + FIREWALL INTELLIGENCE CENTER
    # Engine: fwaudit_intel.py (no network). Live search: fwaudit_algosec.global_search.
    # =========================================================================
    in_state = {"mod": None, "index": None, "index_as_of": None, "index_at": None}

    def _intel_module():
        if in_state["mod"] is None:
            import importlib.util as _ilu
            pth = os.path.join(tool_dir(), "fwaudit_intel.py")
            if not os.path.isfile(pth):
                raise AuditError("fwaudit_intel.py was not found next to the tool (%s)." % tool_dir())
            spec_ = _ilu.spec_from_file_location("fwaudit_intel", pth)
            mod_ = _ilu.module_from_spec(spec_)
            spec_.loader.exec_module(mod_)
            core_ = sys.modules.get(__name__)
            if core_ is None or not hasattr(core_, "run_audit"):
                import types as _types
                core_ = _types.SimpleNamespace(**globals())
            _register_module(mod_, core_)
            in_state["mod"] = mod_
        return in_state["mod"]

    def _snap_root():
        return os.path.join(_as_data_root(), "snapshots")

    def _get_index(as_of=None, force=False):
        """Called from worker threads. Rebuilt when snapshots changed or as_of differs."""
        I_ = _intel_module()
        if force or in_state["index"] is None or in_state["index_as_of"] != as_of or as_state.get("snapshots_changed"):
            in_state["index"] = I_.RuleIndex.from_snapshots(_snap_root(), load_config(), as_of)
            in_state["index_as_of"] = as_of
            as_state["snapshots_changed"] = False
        return in_state["index"]

    def _review_lookup_fn():
        try:
            with open(_rv_paths()["reviews"], "r", encoding="utf-8") as f:
                items_ = (json.load(f) or {}).get("items") or {}
        except (OSError, ValueError):
            items_ = {}
        by_rule = {}
        for k_, it_ in items_.items():
            p_ = k_.split("|")
            if len(p_) >= 2:
                by_rule[(p_[0], p_[1])] = it_.get("status")
        return lambda rec: by_rule.get((rec["fw"], rec["rule_id"]))

    def _tree_table(parent, cols, widths, height=10):
        wrap_ = tk.Frame(parent, bg=UI["card"])
        wrap_.pack(fill="both", expand=True)
        tv_ = ttk.Treeview(wrap_, columns=cols, show="tree headings", height=height)
        tv_.column("#0", width=_px(18), stretch=False)
        for c_, w_ in zip(cols, widths):
            tv_.heading(c_, text=c_)
            tv_.column(c_, width=w_, anchor="w")
        ys_ = ttk.Scrollbar(wrap_, orient="vertical", command=tv_.yview)
        xs_ = ttk.Scrollbar(wrap_, orient="horizontal", command=tv_.xview)
        tv_.configure(yscrollcommand=ys_.set, xscrollcommand=xs_.set)
        ys_.pack(side="right", fill="y")
        xs_.pack(side="bottom", fill="x")
        tv_.pack(side="left", fill="both", expand=True)
        return tv_

    # ------------------------------------------------ Global Firewall Search
    p_gs = pages["gsearch"]
    gs_state = {"result": None, "rows": [], "fw_sel": [], "show_nv": False}
    gs_banner = _conn_banner(p_gs)
    gs_pw = ttk.PanedWindow(p_gs, orient="horizontal")
    gs_pw.pack(fill="both", expand=True)
    gs_left = tk.Frame(gs_pw, bg=UI["bg"])
    gs_right = tk.Frame(gs_pw, bg=UI["bg"])
    gs_pw.add(gs_left, weight=2)
    gs_pw.add(gs_right, weight=5)
    gs_fcard, gs_fin = make_card(gs_left, "Search filters")
    gs_fcard.pack(fill="both", expand=True, padx=(0, 6))
    gs_nb = ttk.Notebook(gs_fin)
    gs_nb.pack(fill="both", expand=True)
    gv = dict((k_, tk.StringVar()) for k_ in ("src", "dst", "either", "service", "port", "protocol", "application", "fw_ip", "vendor",
                                               "group", "dcdr", "rule_name", "rule_id", "action", "from_zone", "to_zone", "enabled",
                                               "min_hits", "max_hits", "rfc", "review", "scope"))
    gv_zero, gv_exact, gv_any = tk.BooleanVar(), tk.BooleanVar(), tk.BooleanVar()
    gv_op, gv_engine = tk.StringVar(value="AND"), tk.StringVar(value="index")
    for k_, d_ in (("protocol", "Any"), ("action", "Any"), ("enabled", "Any"), ("dcdr", "Any"), ("review", "Any"), ("scope", "All firewalls")):
        gv[k_].set(d_)

    def _form(tab_title, fields):
        fr_ = tk.Frame(gs_nb, bg=UI["card"], padx=8, pady=8)
        gs_nb.add(fr_, text=tab_title)
        fr_.columnconfigure(1, weight=1)
        for i_, (lab_, key_, kind_, extra_) in enumerate(fields):
            tk.Label(fr_, text=lab_, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 8, "bold"), anchor="w").grid(row=i_, column=0, sticky="w", pady=2)
            if kind_ == "combo":
                w_ = ttk.Combobox(fr_, textvariable=gv[key_], values=extra_, state="readonly", width=16)
            elif kind_ == "check":
                w_ = ttk.Checkbutton(fr_, variable=extra_)
            else:
                w_ = ttk.Entry(fr_, textvariable=gv[key_], width=18)
            w_.grid(row=i_, column=1, sticky="ew", padx=(6, 0), pady=2)
            if kind_ == "entry" and extra_:
                tk.Label(fr_, text=extra_, bg=UI["card"], fg=UI["faint"], font=("Segoe UI", 7)).grid(row=i_, column=2, sticky="w", padx=4)
        return fr_

    _form("Network", [("Source IP / CIDR", "src", "entry", "e.g. 10.10.10.10"), ("Destination IP / CIDR", "dst", "entry", "172.16.10.0/24"),
                      ("Source OR destination", "either", "entry", "either side"), ("Service name", "service", "entry", "TCP-443, https*"),
                      ("Port", "port", "entry", "443 or 8080-8090"), ("Protocol", "protocol", "combo", ["Any", "TCP", "UDP", "ICMP"]),
                      ("Application", "application", "entry", "")])
    gs_fw_tab = _form("Firewall", [("Scope", "scope", "combo", ["All firewalls", "Selected firewalls"]),
                                   ("Vendor / type", "vendor", "combo", []), ("Group", "group", "combo", []),
                                   ("DC / DR", "dcdr", "combo", ["Any", "DC", "DR", "Unclassified"]), ("Firewall IP", "fw_ip", "entry", "")])
    gs_fw_lbl = tk.StringVar(value="No firewalls chosen")
    ttk.Button(gs_fw_tab, text="Choose firewalls…", command=lambda: _gs_choose_fw()).grid(row=6, column=0, sticky="w", pady=(6, 0))
    tk.Label(gs_fw_tab, textvariable=gs_fw_lbl, bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 8, "bold"), anchor="w",
             wraplength=_px(200), justify="left").grid(row=6, column=1, columnspan=2, sticky="w", padx=6, pady=(6, 0))
    _form("Rule & RFC", [("Rule name", "rule_name", "entry", "wildcard *"), ("Rule ID", "rule_id", "entry", ""),
                         ("Action", "action", "combo", ["Any", "Allow", "Deny"]), ("From zone", "from_zone", "entry", ""),
                         ("To zone", "to_zone", "entry", ""), ("Status", "enabled", "combo", ["Any", "Enabled", "Disabled"]),
                         ("Hits at least", "min_hits", "entry", ""), ("Hits at most", "max_hits", "entry", ""),
                         ("Zero-hit only", "zero", "check", gv_zero), ("RFC number", "rfc", "entry", "RFC251007622"),
                         ("Review status", "review", "combo", ["Any", "Pending Review", "Approved", "Rejected"])])
    gs_opt = tk.Frame(gs_fin, bg=UI["card"])
    gs_opt.pack(fill="x", pady=(6, 0))
    tk.Label(gs_opt, text="Combine", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=0, column=0, sticky="w")
    ttk.Radiobutton(gs_opt, text="AND", value="AND", variable=gv_op).grid(row=0, column=1, sticky="w")
    ttk.Radiobutton(gs_opt, text="OR", value="OR", variable=gv_op).grid(row=0, column=2, sticky="w")
    ttk.Checkbutton(gs_opt, text="Exact match", variable=gv_exact).grid(row=1, column=0, columnspan=2, sticky="w")
    ttk.Checkbutton(gs_opt, text="Include ANY rules", variable=gv_any).grid(row=1, column=2, columnspan=2, sticky="w")
    tk.Label(gs_opt, text="Engine", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=2, column=0, sticky="w", pady=(4, 0))
    ttk.Radiobutton(gs_opt, text="PolicyPulse index (stored AlgoSec snapshots)", value="index", variable=gv_engine).grid(row=2, column=1, columnspan=3, sticky="w", pady=(4, 0))
    ttk.Radiobutton(gs_opt, text="AlgoSec live search (connected)", value="live", variable=gv_engine).grid(row=3, column=1, columnspan=3, sticky="w")
    gs_btns = tk.Frame(gs_fin, bg=UI["card"])
    gs_btns.pack(fill="x", pady=(6, 0))
    gs_go = ttk.Button(gs_btns, text="🔎  Search", style="DXC.TButton")
    gs_go.pack(side="left", fill="x", expand=True)
    ttk.Button(gs_btns, text="Clear", command=lambda: _gs_clear()).pack(side="left", padx=4)
    gs_btns2 = tk.Frame(gs_fin, bg=UI["card"])
    gs_btns2.pack(fill="x", pady=(4, 0))
    gv_saved = tk.StringVar()
    gs_saved_cb = ttk.Combobox(gs_btns2, textvariable=gv_saved, state="readonly", width=18)
    gs_saved_cb.pack(side="left", fill="x", expand=True)
    ttk.Button(gs_btns2, text="Save…", command=lambda: _gs_save()).pack(side="left", padx=(4, 0))
    gv_hist = tk.StringVar()
    gs_hist_cb = ttk.Combobox(gs_fin, textvariable=gv_hist, state="readonly")
    gs_hist_cb.pack(fill="x", pady=(4, 0))
    gs_prog = _progress_row(gs_fin)

    gs_vpw = ttk.PanedWindow(gs_right, orient="vertical")
    gs_vpw.pack(fill="both", expand=True)
    gs_rcard, gs_rin = make_card(gs_vpw, "Results")
    gs_dcard, gs_din = make_card(gs_vpw, "Rule detail & evidence")
    gs_vpw.add(gs_rcard, weight=3)
    gs_vpw.add(gs_dcard, weight=2)
    gs_sum = tk.StringVar(value="Run a search. Index searches use the stored AlgoSec snapshots (sync on AlgoSec Live).")
    gs_sum_lbl = tk.Label(gs_rin, textvariable=gs_sum, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 9, "bold"), anchor="w",
                          justify="left", wraplength=_px(900))
    gs_sum_lbl.pack(fill="x")
    gs_rbar = tk.Frame(gs_rin, bg=UI["card"])
    gs_rbar.pack(fill="x", pady=(4, 6))
    gv_group = tk.BooleanVar(value=True)
    ttk.Checkbutton(gs_rbar, text="Group by firewall", variable=gv_group, command=lambda: _gs_render()).pack(side="left")
    gs_nv_btn = ttk.Button(gs_rbar, text="Not verifiable (0)", state="disabled", command=lambda: _gs_toggle_nv())
    gs_nv_btn.pack(side="left", padx=8)
    gs_exp_csv = ttk.Button(gs_rbar, text="⬇ CSV", state="disabled", command=lambda: _gs_export(".csv"))
    gs_exp_csv.pack(side="right")
    gs_exp_x = ttk.Button(gs_rbar, text="⬇ Excel", style="DXC.TButton", state="disabled", command=lambda: _gs_export(".xlsx"))
    gs_exp_x.pack(side="right", padx=4)
    GS_COLS = ("Firewall Name", "Firewall Type", "Rule ID", "Rule Name", "Source", "Destination", "Service", "Port", "Protocol", "Action",
               "Hit Count", "Last Hit", "RFC", "Rule Status", "Last Updated", "Match Type")
    gs_tree = _tree_table(gs_rin, GS_COLS, (130, 95, 80, 150, 150, 150, 110, 70, 60, 60, 60, 100, 110, 70, 115, 210))
    gs_tree.tag_configure("fw", background=UI["na_soft"], font=("Segoe UI", 9, "bold"))
    gs_tree.tag_configure("any", foreground=UI["warn"])
    gs_tree.tag_configure("nv", foreground=UI["muted"])
    make_sortable(gs_tree, GS_COLS)
    gs_det = tk.Text(gs_din, wrap="word", bg=UI["card"], fg=UI["text"], relief="flat", font=("Segoe UI", 9), height=8)
    gs_det.pack(fill="both", expand=True)
    gs_det.tag_configure("h", font=("Segoe UI", 10, "bold"), foreground=UI["ink"])
    gs_det.tag_configure("k", font=("Segoe UI", 9, "bold"), foreground=UI["muted"])
    gs_det.tag_configure("ev", foreground=UI["primary_hover"])

    def _gs_store():
        return _intel_module().SearchStore(os.path.join(tool_dir(), "fwaudit_searches.json"))

    def _gs_refresh_lists():
        try:
            st_ = _gs_store()
        except AuditError:
            return
        gs_saved_cb.configure(values=sorted(st_.data["saved"]))
        hist_ = ["%s  •  %s  •  %s hits  •  %s" % (h_["at"], h_["engine"], h_["count"], _intel_module().describe_filters(h_["filters"]))[:160]
                 for h_ in st_.data["history"][:40]]
        gs_hist_cb.configure(values=hist_)
        gs_state["history"] = st_.data["history"][:40]

    def _gs_collect():
        f_ = dict((k_, v_.get().strip()) for k_, v_ in gv.items())
        for k_ in ("protocol", "action", "enabled", "dcdr", "review"):
            if f_[k_] == "Any":
                f_[k_] = ""
        if f_["protocol"]:
            f_["protocol"] = f_["protocol"].lower()
        f_["zero_hit"] = bool(gv_zero.get())
        f_["exact"], f_["include_any"], f_["op"] = bool(gv_exact.get()), bool(gv_any.get()), gv_op.get()
        if f_.pop("scope") == "Selected firewalls":
            f_["firewalls"] = list(gs_state["fw_sel"])
        return f_

    def _gs_apply(f_):
        _gs_clear(render=False)
        for k_, v_ in f_.items():
            if k_ in gv and not isinstance(v_, (list, bool)):
                gv[k_].set({"tcp": "TCP", "udp": "UDP", "icmp": "ICMP"}.get(v_, v_) if k_ == "protocol" else v_)
        gv_zero.set(bool(f_.get("zero_hit")))
        gv_exact.set(bool(f_.get("exact")))
        gv_any.set(bool(f_.get("include_any")))
        gv_op.set(f_.get("op", "AND"))
        if f_.get("firewalls"):
            gs_state["fw_sel"] = list(f_["firewalls"])
            gv["scope"].set("Selected firewalls")
            gs_fw_lbl.set("%d chosen: %s" % (len(f_["firewalls"]), ", ".join(f_["firewalls"][:4])))

    def _gs_clear(render=True):
        for k_, v_ in gv.items():
            v_.set("")
        for k_, d_ in (("protocol", "Any"), ("action", "Any"), ("enabled", "Any"), ("dcdr", "Any"), ("review", "Any"), ("scope", "All firewalls")):
            gv[k_].set(d_)
        gv_zero.set(False)
        gv_exact.set(False)
        gv_any.set(False)
        gv_op.set("AND")
        gs_state["fw_sel"] = []
        gs_fw_lbl.set("No firewalls chosen")

    def _gs_known_firewalls():
        fws_ = collections.OrderedDict()
        idx_ = in_state.get("index")
        if idx_ is not None:
            for k_, fi_ in idx_.firewalls.items():
                fws_[k_] = {"display": k_, "tree": fi_["tree"], "brand": fi_["brand"], "group": fi_["group"] or fi_["tab"], "ip": fi_["ip"]}
        for d_ in as_state["devices"]:
            fws_.setdefault(d_["display"], {"display": d_["display"], "tree": d_["tree"], "brand": d_.get("brand", ""),
                                            "group": d_.get("group", ""), "ip": d_.get("ip", "")})
        return fws_

    def _gs_choose_fw():
        fws_ = _gs_known_firewalls()
        if not fws_:
            messagebox.showinfo("Firewalls", "No firewalls known yet. Connect on AlgoSec Live, or run a daily sync to build the index.")
            return
        dlg_ = tk.Toplevel(root)
        dlg_.title("Choose firewalls")
        dlg_.transient(root)
        dlg_.geometry("%dx%d" % (_px(520), _px(460)))
        v_f = tk.StringVar()
        ttk.Entry(dlg_, textvariable=v_f).pack(fill="x", padx=10, pady=(10, 4))
        tv_ = ttk.Treeview(dlg_, columns=("Firewall", "Type", "Group", "IP"), show="headings", selectmode="extended")
        for c_, w_ in zip(("Firewall", "Type", "Group", "IP"), (180, 110, 110, 90)):
            tv_.heading(c_, text=c_)
            tv_.column(c_, width=w_)
        tv_.pack(fill="both", expand=True, padx=10)

        def fill(*_):
            q_ = v_f.get().lower()
            tv_.delete(*tv_.get_children())
            for k_, f_ in fws_.items():
                if q_ and q_ not in " ".join(str(x) for x in f_.values()).lower():
                    continue
                tv_.insert("", "end", iid=k_, values=(k_, f_["brand"], f_["group"], f_["ip"]))
                if k_ in gs_state["fw_sel"]:
                    tv_.selection_add(k_)
        v_f.trace_add("write", fill)
        fill()
        bb_ = tk.Frame(dlg_)
        bb_.pack(fill="x", padx=10, pady=10)

        def ok():
            gs_state["fw_sel"] = list(tv_.selection())
            gv["scope"].set("Selected firewalls" if gs_state["fw_sel"] else "All firewalls")
            gs_fw_lbl.set(("%d chosen: %s" % (len(gs_state["fw_sel"]), ", ".join(gs_state["fw_sel"][:4]))) if gs_state["fw_sel"] else "No firewalls chosen")
            dlg_.destroy()
        ttk.Button(bb_, text="Select all", command=lambda: tv_.selection_set(tv_.get_children())).pack(side="left")
        ttk.Button(bb_, text="OK", style="DXC.TButton", command=ok).pack(side="right")

    def _gs_run(override=None):
        f_ = override if override is not None else _gs_collect()
        I_ = _intel_module()
        engine_ = gv_engine.get()
        try:
            I_.prepare_filters(dict(f_))
        except ValueError as e_:
            messagebox.showwarning("Search filters", str(e_))
            return
        if f_.get("firewalls") == [] and gv["scope"].get() == "Selected firewalls":
            messagebox.showwarning("Search", "Choose the firewalls, or set Scope to All firewalls.")
            return
        cl_ = as_state.get("client")
        if engine_ == "live" and cl_ is None:
            messagebox.showinfo("AlgoSec live search", "Connect on AlgoSec Live first, or use the PolicyPulse index.")
            return
        rv_fn = _review_lookup_fn()

        def work(prog):
            prog(0, 2, "Loading PolicyPulse index")
            try:
                idx_ = _get_index()
            except Exception:
                idx_ = None
            if engine_ == "index":
                if idx_ is None or not idx_.rules:
                    raise AuditError("The PolicyPulse index is empty. Run 'Daily review (sync + diff)' on AlgoSec Live to store snapshots first.")
                prog(1, 2, "Searching %d rules" % len(idx_.rules))
                res_ = I_.search_index(idx_, f_, rv_fn)
            else:
                m_ = _as_module()
                fwmap_ = _gs_known_firewalls()
                trees_ = None
                if f_.get("firewalls"):
                    trees_ = [fwmap_[x]["tree"] for x in f_["firewalls"] if x in fwmap_]
                elif f_.get("group") or f_.get("vendor") or f_.get("dcdr") or f_.get("fw_ip"):
                    trees_ = [v_["tree"] for k_, v_ in fwmap_.items()
                              if (not f_.get("group") or f_["group"].lower() in (v_["group"] or "").lower())
                              and (not f_.get("vendor") or f_["vendor"].lower() in (v_["brand"] or "").lower())
                              and (not f_.get("fw_ip") or f_["fw_ip"] in (v_["ip"] or ""))
                              and (not f_.get("dcdr") or I_.dc_dr_of(k_, v_["group"], v_["group"]) == f_["dcdr"])]
                    if not trees_:
                        raise AuditError("No firewall matches the firewall filters.")
                prog(1, 2, "AlgoSec search on %s" % ("ALL_FIREWALLS" if not trees_ else "%d firewall(s)" % len(trees_)))
                live_ = m_.global_search(cl_, _as_settings(), f_, trees=trees_, op=f_.get("op", "AND"), exact=f_.get("exact"),
                                         include_any=f_.get("include_any"), progress=_as_log)
                res_ = I_.merge_algosec_results(live_, idx_, f_)
            prog(2, 2, "Done")
            return res_

        def done(res_):
            gs_state["result"] = res_
            gs_state["show_nv"] = False
            _gs_render()
            st_ = _gs_store()
            st_.add_history(f_, res_["engine"], res_["total"], _ov_user())
            _gs_refresh_lists()
            record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "GLOBAL_SEARCH", "SUCCESS",
                                "%s: %d rule(s) | %s" % (res_["engine"], res_["total"], I_.describe_filters(f_))[:280])
            for b_ in (gs_exp_x, gs_exp_csv):
                b_.configure(state="normal")
        _pg_run("gsearch", work, done, "Searching firewall rules…", gs_prog)

    def _gs_render():
        res_ = gs_state.get("result")
        gs_tree.delete(*gs_tree.get_children())
        if not res_:
            return
        I_ = _intel_module()
        rows_ = res_["not_verifiable"] if gs_state["show_nv"] else res_["results"]
        gs_state["rows"] = rows_
        n_fw = len(set(r_["Firewall Name"] for r_ in rows_))
        fr_ = res_.get("freshness") or {}
        if res_["engine"] == "PolicyPulse index":
            fresh_ = "Index: %d firewall(s), snapshots %s .. %s" % (fr_.get("firewalls", 0), fr_.get("oldest") or "?", fr_.get("newest") or "?")
        else:
            fresh_ = "AlgoSec live search at %s (query: %s)%s" % (fr_.get("live_at"), res_.get("query"),
                                                                  ("  •  AlgoSec reported %s rules" % res_.get("algosec_total")) if res_.get("algosec_total") is not None else "")
        cap_ = "   ⚠ AlgoSec's 5,000-rule search limit was reached — results may be incomplete; narrow the search." if res_.get("capped") else ""
        gs_sum.set("%s%d rule(s) on %d firewall(s)  •  %s  •  %s%s" % (
            "NOT VERIFIABLE: " if gs_state["show_nv"] else "", len(rows_), n_fw, res_["engine"], fresh_, cap_))
        gs_sum_lbl.configure(fg=UI["bad"] if cap_ else UI["text"])
        gs_nv_btn.configure(text=("Back to matches (%d)" % res_["total"]) if gs_state["show_nv"] else "Not verifiable (%d)" % len(res_["not_verifiable"]),
                            state="normal" if res_["not_verifiable"] or gs_state["show_nv"] else "disabled")
        parents_ = {}
        for i_, r_ in enumerate(rows_):
            vals_ = tuple(r_[c_] for c_ in GS_COLS)
            tg_ = ("nv",) if gs_state["show_nv"] else (("any",) if "ANY" in r_["Match Type"] else ())
            par_ = ""
            if gv_group.get():
                fw_ = r_["Firewall Name"]
                if fw_ not in parents_:
                    parents_[fw_] = gs_tree.insert("", "end", text="", open=True, tags=("fw",),
                                                   values=(fw_, r_["Firewall Type"]) + ("",) * (len(GS_COLS) - 2))
                par_ = parents_[fw_]
            gs_tree.insert(par_, "end", iid="r%d" % i_, values=vals_, tags=tg_)
        for fw_, iid_ in parents_.items():
            n_ = len(gs_tree.get_children(iid_))
            gs_tree.item(iid_, values=(fw_, gs_tree.item(iid_, "values")[1], "", "%d matching rule(s)" % n_) + ("",) * (len(GS_COLS) - 4))

    def _gs_toggle_nv():
        gs_state["show_nv"] = not gs_state["show_nv"]
        _gs_render()

    def _gs_detail(_e=None):
        sel_ = [s_ for s_ in gs_tree.selection() if s_.startswith("r")]
        gs_det.configure(state="normal")
        gs_det.delete("1.0", "end")
        if sel_:
            r_ = gs_state["rows"][int(sel_[0][1:])]
            I_ = _intel_module()
            gs_det.insert("end", "%s  •  rule %s  %s\n" % (r_["Firewall Name"], r_["_rule_num"] or r_["Rule ID"], r_["Rule Name"]), "h")
            for c_ in ("Firewall Type", "Rule ID", "Source", "Destination", "Service", "Port", "Protocol", "Action", "Rule Status",
                       "Hit Count", "Last Hit", "RFC", "Last Updated"):
                gs_det.insert("end", "%s: " % c_, "k")
                gs_det.insert("end", "%s\n" % r_[c_])
            rec_ = r_.get("_rec") or {}
            if rec_.get("from_zone") or rec_.get("to_zone"):
                gs_det.insert("end", "Zones: ", "k")
                gs_det.insert("end", "%s → %s\n" % (rec_.get("from_zone") or "N/A", rec_.get("to_zone") or "N/A"))
            gs_det.insert("end", "\nWhy it matched\n", "h")
            gs_det.insert("end", "%s\n%s\n" % (r_["Match Type"], r_["Match Reason"]))
            ev_ = I_.rfc_evidence(r_, I_.audit_history_by_rule(os.path.join(tool_dir(), "fwaudit_history.db")),
                                  I_.rfc_sheets_available(var["rfc"].get().strip()))
            gs_det.insert("end", "\nRFC evidence\n", "h")
            gs_det.insert("end", ("\n".join("• " + x for x in ev_) or "No RFC evidence for this rule (no RFC number in its name/description).") + "\n", "ev")
            gs_det.insert("end", "\nSource of this data: ", "k")
            gs_det.insert("end", r_["Data Source"])
        gs_det.configure(state="disabled")

    gs_tree.bind("<<TreeviewSelect>>", _gs_detail)

    def _gs_export(ext_):
        res_ = gs_state.get("result")
        if not res_:
            return
        p_ = filedialog.asksaveasfilename(initialdir=_rv_paths()["exports"], initialfile="PolicyPulse_Firewall_Search_%s%s" % (_stamp(), ext_),
                                          defaultextension=ext_, filetypes=[("Excel", "*.xlsx")] if ext_ == ".xlsx" else [("CSV", "*.csv")])
        if not p_:
            return
        os.makedirs(os.path.dirname(p_), exist_ok=True)
        _intel_module().export_results(res_, p_, _ov_user())
        toast("Search results exported", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))

    def _gs_save():
        from tkinter import simpledialog
        nm_ = simpledialog.askstring("Save search", "Name for this search:", parent=root)
        if nm_:
            try:
                _gs_store().save_search(nm_, _gs_collect())
            except ValueError as e_:
                messagebox.showwarning("Save search", str(e_))
                return
            _gs_refresh_lists()
            toast("Search saved", nm_, "ok")

    def _gs_load_saved(_e=None):
        f_ = _gs_store().data["saved"].get(gv_saved.get())
        if f_:
            _gs_apply(f_)

    def _gs_load_hist(_e=None):
        i_ = gs_hist_cb.current()
        h_ = (gs_state.get("history") or [])[i_] if i_ >= 0 else None
        if h_:
            _gs_apply(h_["filters"])
            gv_engine.set("live" if "AlgoSec" in h_["engine"] else "index")

    gs_saved_cb.bind("<<ComboboxSelected>>", _gs_load_saved)
    gs_hist_cb.bind("<<ComboboxSelected>>", _gs_load_hist)
    gs_go.configure(command=_gs_run)

    def _gs_conn_changed():
        gs_banner()
        if as_state.get("snapshots_changed"):
            in_state["index"] = None

    as_state["listeners"].append(_gs_conn_changed)
    _init_sash(gs_vpw, 0.6)

    def _init_hsash(pw_, frac_):
        def _set(_e=None):
            w_ = pw_.winfo_width()
            if w_ > _px(400) and not getattr(pw_, "_hsash_done", False):
                pw_._hsash_done = True
                try:
                    pw_.sashpos(0, int(w_ * frac_))
                except Exception:
                    pass
        pw_.bind("<Configure>", _set, add="+")

    _init_hsash(gs_pw, 0.27)
    try:
        _gs_refresh_lists()
    except Exception:
        pass

    def open_search_with(filters_, engine_="index"):
        _gs_apply(filters_)
        gv_engine.set(engine_)
        select_page("gsearch")
        _gs_run(dict(filters_, op=filters_.get("op", "AND")))

    # ------------------------------------------- Firewall Intelligence Center
    p_ic = pages["intel"]
    ic_state = {"dash": None, "drill": None, "drill_rows": []}
    ic_top = tk.Frame(p_ic, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"], padx=12, pady=6)
    ic_top.pack(fill="x", pady=(0, 8))
    ic_fresh = tk.StringVar(value="Not loaded yet — press Refresh.")
    # buttons first (packed right) so a long freshness line can never squeeze them
    for txt_, cmd_, sty_ in (("⬇ Report", lambda: _ic_report(), None), ("Sync details", lambda: _ic_sync_details(), None),
                             ("Sync All Firewalls…", lambda: _ic_sync(), None),
                             ("Optimize scope…", lambda: _ic_optimize(), None), ("↻ Refresh", lambda: _ic_refresh(), "DXC.TButton")):
        (ttk.Button(ic_top, text=txt_, command=cmd_, style=sty_) if sty_ else ttk.Button(ic_top, text=txt_, command=cmd_)).pack(side="right", padx=3)
    ic_fresh_lbl = tk.Label(ic_top, textvariable=ic_fresh, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 9, "bold"), anchor="w",
                            justify="left")
    ic_fresh_lbl.pack(side="left", fill="x", expand=True)
    ic_fresh_lbl.bind("<Configure>", lambda e: ic_fresh_lbl.configure(wraplength=max(_px(200), e.width - 6)))
    ic_flt = tk.Frame(p_ic, bg=UI["bg"])
    ic_flt.pack(fill="x", pady=(0, 8))
    icv = dict((k_, tk.StringVar(value="All")) for k_ in ("firewall", "group", "vendor", "dcdr", "as_of"))
    ic_combos = {}
    for k_, lab_ in (("firewall", "Firewall"), ("group", "Group"), ("vendor", "Vendor"), ("dcdr", "DC / DR"), ("as_of", "Snapshot as of")):
        tk.Label(ic_flt, text=lab_, bg=UI["bg"], fg=UI["muted"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 4))
        cb_ = ttk.Combobox(ic_flt, textvariable=icv[k_], state="readonly", width=16 if k_ != "dcdr" else 13,
                           values=["All", "DC", "DR", "Unclassified"] if k_ == "dcdr" else ["All"])
        cb_.pack(side="left", padx=(0, 12))
        cb_.bind("<<ComboboxSelected>>", lambda _e, k=k_: _ic_refresh(rebuild=(k == "as_of")))
        ic_combos[k_] = cb_
    ttk.Button(ic_flt, text="Reset", command=lambda: ([v_.set("All") for v_ in icv.values()], _ic_refresh())).pack(side="left")
    ic_prog_v = tk.StringVar(value="")
    tk.Label(ic_flt, textvariable=ic_prog_v, bg=UI["bg"], fg=UI["muted"], font=("Segoe UI", 8)).pack(side="right")
    ic_sync_v = tk.StringVar(value="")
    ic_sync_lbl = tk.Label(p_ic, textvariable=ic_sync_v, bg=UI["bg"], fg=UI["muted"], font=("Segoe UI", 8, "bold"), anchor="w", justify="left")
    ic_sync_lbl.pack(fill="x", pady=(0, 6))
    ic_sync_lbl.bind("<Configure>", lambda e: ic_sync_lbl.configure(wraplength=max(_px(200), e.width - 6)))

    IC_CARDS = [("firewalls", UI["primary"]), ("rules", UI["ink"]), ("enabled", UI["ok"]), ("disabled", UI["muted"]),
                ("zero_hit", UI["bad"]), ("unused_objects", UI["warn"]), ("risky", UI["bad"]), ("shadowed", UI["warn"]),
                ("redundant", UI["warn"]), ("needs_opt", UI["primary"]), ("pending_reviews", UI["warn"]), ("approved", UI["ok"])]
    ic_cards = tk.Frame(p_ic, bg=UI["bg"])
    ic_cards.pack(fill="x", pady=(0, 8))
    ic_card_vars = {}
    for i_, (k_, col_) in enumerate(IC_CARDS):
        c_ = tk.Frame(ic_cards, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"], cursor="hand2")
        c_.grid(row=i_ // 6, column=i_ % 6, sticky="nsew", padx=(0 if i_ % 6 == 0 else 6, 0), pady=(0 if i_ < 6 else 6, 0))
        ic_cards.columnconfigure(i_ % 6, weight=1)
        tk.Frame(c_, bg=col_, height=3).pack(fill="x")
        v_val, v_lab, v_note = tk.StringVar(value="—"), tk.StringVar(value=k_), tk.StringVar(value="")
        w1_ = tk.Label(c_, textvariable=v_val, bg=UI["card"], fg=col_, font=("Segoe UI", 15, "bold"), anchor="w", padx=10)
        w1_.pack(fill="x", pady=(2, 0))
        w2_ = tk.Label(c_, textvariable=v_lab, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 8, "bold"), anchor="w", padx=10)
        w2_.pack(fill="x")
        w3_ = tk.Label(c_, textvariable=v_note, bg=UI["card"], fg=UI["faint"], font=("Segoe UI", 7), anchor="w", padx=10)
        w3_.pack(fill="x", pady=(0, 4))
        for w_ in (c_, w1_, w2_, w3_):
            w_.bind("<Button-1>", lambda _e, k=k_: _ic_drill(k))
            w_.bind("<Enter>", lambda _e, cc=c_: cc.configure(highlightbackground=UI["primary"]))
            w_.bind("<Leave>", lambda _e, cc=c_: cc.configure(highlightbackground=UI["border"]))
        ic_card_vars[k_] = (v_val, v_lab, v_note)

    ic_nb = ttk.Notebook(p_ic)
    ic_nb.pack(fill="both", expand=True)
    ic_charts = tk.Frame(ic_nb, bg=UI["bg"])
    ic_drill_fr = tk.Frame(ic_nb, bg=UI["card"], padx=8, pady=8)
    ic_nb.add(ic_charts, text="  Charts  ")
    ic_nb.add(ic_drill_fr, text="  Drill-down  ")
    IC_CHARTS = [("rules_by_fw", "Rules by firewall (click a bar)"), ("vendor", "Firewalls by vendor"), ("dcdr", "DC vs DR rules"),
                 ("zero_by_fw", "Zero-hit rules by firewall"), ("opt_categories", "Optimization findings by category"),
                 ("trend", "Policy size over time (stored snapshots)")]
    ic_canv = {}
    for i_, (k_, ttl_) in enumerate(IC_CHARTS):
        cc_, ci_ = make_card(ic_charts, ttl_, compact=True)
        cc_.grid(row=i_ // 3, column=i_ % 3, sticky="nsew", padx=(0 if i_ % 3 == 0 else 6, 0), pady=(0 if i_ < 3 else 6, 0))
        ic_charts.columnconfigure(i_ % 3, weight=1)
        ic_charts.rowconfigure(i_ // 3, weight=1)
        cv_ = tk.Canvas(ci_, bg=UI["card"], highlightthickness=0, height=_px(120))
        cv_.pack(fill="both", expand=True)
        cv_.bind("<Configure>", lambda _e: _ic_draw_charts())
        ic_canv[k_] = cv_
    ic_dbar = tk.Frame(ic_drill_fr, bg=UI["card"])
    ic_dbar.pack(fill="x", pady=(0, 6))
    ic_dtitle = tk.StringVar(value="Click a card or chart bar to list the underlying rules / findings.")
    tk.Label(ic_dbar, textvariable=ic_dtitle, bg=UI["card"], fg=UI["ink"], font=("Segoe UI", 9, "bold"), anchor="w").pack(side="left")
    ic_dexp = ttk.Button(ic_dbar, text="⬇ Excel", state="disabled", command=lambda: _ic_drill_export())
    ic_dexp.pack(side="right")
    ic_dsearch = ttk.Button(ic_dbar, text="Open in Global Search", state="disabled", command=lambda: _ic_open_search())
    ic_dsearch.pack(side="right", padx=4)
    ic_dwrap = tk.Frame(ic_drill_fr, bg=UI["card"])
    ic_dwrap.pack(fill="both", expand=True)
    ic_dtree = {"tv": None}

    def _ic_scope():
        sc_ = {}
        if icv["firewall"].get() not in ("", "All"):
            sc_["firewalls"] = [icv["firewall"].get()]
        for k_ in ("group", "vendor", "dcdr"):
            if icv[k_].get() not in ("", "All"):
                sc_[k_] = icv[k_].get()
        return sc_

    def _ic_refresh(rebuild=False):
        try:
            ic_sync_v.set(_ic_sync_line())
        except Exception:
            pass
        I_ = _intel_module()
        as_of_ = None if icv["as_of"].get() in ("", "All") else icv["as_of"].get()
        scope_ = _ic_scope()

        def work(prog):
            prog(0, 4, "Loading snapshots")
            idx_ = _get_index(as_of_, force=rebuild)
            prog(1, 4, "Loading analysis runs")
            opt_ = I_.latest_runs(os.path.join(_as_data_root(), "optimization", "runs"), "optimization")
            tight_ = I_.latest_runs(os.path.join(_as_data_root(), "tightening", "runs"), "tightening")
            try:
                with open(_rv_paths()["reviews"], "r", encoding="utf-8") as f:
                    rv_ = json.load(f)
            except (OSError, ValueError):
                rv_ = {}
            prog(2, 4, "Computing metrics")
            dash_ = I_.compute_dashboard(idx_, opt_, tight_, rv_, scope_, as_state["devices"] if as_state.get("client") else None)
            prog(3, 4, "Policy trend")
            dash_["charts"]["trend"] = I_.snapshot_trend(_snap_root())
            dash_["dates"] = sorted(d for d in (os.listdir(_snap_root()) if os.path.isdir(_snap_root()) else []) if re.match(r"^\d{4}-\d{2}-\d{2}$", d))
            dash_["index"] = idx_
            dash_["opt_runs"] = opt_
            prog(4, 4, "Done")
            return dash_

        def done(d_):
            ic_state["dash"] = d_
            idx_ = d_["index"]
            fws_ = sorted(idx_.firewalls)
            ic_combos["firewall"].configure(values=["All"] + fws_)
            ic_combos["group"].configure(values=["All"] + sorted(set((fi_["group"] or fi_["tab"]) for fi_ in idx_.firewalls.values())))
            ic_combos["vendor"].configure(values=["All"] + sorted(set(fi_["brand"] for fi_ in idx_.firewalls.values())))
            ic_combos["as_of"].configure(values=["All"] + list(reversed(d_["dates"])))
            fr_ = d_["freshness"]
            opt_at = max((v_["at"] for v_ in d_["opt_runs"].values()), default="")
            ic_fresh.set("NOT real-time — stored data.  Snapshots: %s .. %s (%d firewall(s))  •  Optimization runs: %s  •  Refreshed %s%s" % (
                fr_["oldest"] or "none", fr_["newest"] or "none", fr_["firewalls"], opt_at or "none",
                datetime.datetime.now().strftime("%H:%M:%S"), "  •  Scope: %s" % json.dumps(d_["scope"]) if d_["scope"] else ""))
            for k_, _c in IC_CARDS:
                m_ = d_["metrics"][k_]
                v_val, v_lab, v_note = ic_card_vars[k_]
                v_val.set("N/A" if m_["value"] is None else "{:,}".format(m_["value"]))
                v_lab.set(m_["label"].upper())
                v_note.set((m_["note"] or ("as of " + m_["as_of"] if m_["as_of"] else m_["source"]))[:48])
            _ic_draw_charts()
            if not idx_.rules:
                toast("No stored AlgoSec data yet", "Run 'Daily review (sync + diff)' on AlgoSec Live to store snapshots.", "warn")
        _pg_run("intel", work, done, "Refreshing Firewall Intelligence…", lambda i, n, t: ic_prog_v.set(("%s (%d/%d)" % (t, i, n)) if n else t))

    def _ic_hbars(cv_, data_, color_, on_click=None, fmt_=lambda v: "{:,}".format(v)):
        cv_.delete("all")
        w_, h_ = max(cv_.winfo_width(), 200), max(cv_.winfo_height(), 100)
        data_ = [d for d in data_ if d[1]][:8]
        if not data_:
            cv_.create_text(w_ / 2, h_ / 2, text="No data in scope", fill=UI["faint"], font=("Segoe UI", 9))
            return
        mx_ = max(v for _, v in data_) or 1
        lab_w = min(_px(130), int(w_ * 0.38))
        rh_ = min(_px(26), (h_ - 8) / float(len(data_)))
        bh_ = min(_px(8), rh_ * 0.32)
        for i_, (lab_, v_) in enumerate(data_):
            y_ = 4 + rh_ * i_ + rh_ / 2
            tg_ = "b%d" % i_
            cv_.create_text(6, y_, text=str(lab_)[:22], anchor="w", fill=UI["text"], font=("Segoe UI", 8), tags=(tg_,))
            x1_ = lab_w + (w_ - lab_w - _px(50)) * v_ / float(mx_)
            cv_.create_rectangle(lab_w, y_ - bh_, lab_w + (w_ - lab_w - _px(50)), y_ + bh_, fill=UI["na_soft"], outline="", tags=(tg_,))
            cv_.create_rectangle(lab_w, y_ - bh_, max(lab_w + 3, x1_), y_ + bh_, fill=color_, outline="", tags=(tg_,))
            cv_.create_text(max(lab_w + 3, x1_) + 6, y_, text=fmt_(v_), anchor="w", fill=UI["ink"], font=("Segoe UI", 8, "bold"), tags=(tg_,))
            if on_click:
                cv_.tag_bind(tg_, "<Button-1>", lambda _e, l=lab_: on_click(l))
                cv_.tag_bind(tg_, "<Enter>", lambda _e: cv_.configure(cursor="hand2"))
                cv_.tag_bind(tg_, "<Leave>", lambda _e: cv_.configure(cursor=""))

    def _ic_donut(cv_, data_):
        cv_.delete("all")
        w_, h_ = max(cv_.winfo_width(), 200), max(cv_.winfo_height(), 100)
        data_ = [d for d in data_ if d[1]]
        if not data_:
            cv_.create_text(w_ / 2, h_ / 2, text="No data in scope", fill=UI["faint"], font=("Segoe UI", 9))
            return
        pal_ = ["#2563EB", "#FF7A45", "#15803D", "#7C3AED", "#B45309", "#0891B2", "#BE185D", "#64748B"]
        tot_ = float(sum(v for _, v in data_))
        r_ = min(h_, w_ * 0.45) / 2 - 6
        cx_, cy_ = r_ + 10, h_ / 2
        start_ = 90.0
        for i_, (lab_, v_) in enumerate(data_):
            ext_ = -360.0 * v_ / tot_
            cv_.create_arc(cx_ - r_, cy_ - r_, cx_ + r_, cy_ + r_, start=start_, extent=ext_ if abs(ext_) < 359.9 else -359.9,
                           fill=pal_[i_ % len(pal_)], outline=UI["card"], width=2)
            start_ += ext_
            ly_ = 10 + i_ * _px(15)
            if ly_ < h_ - 6:
                cv_.create_rectangle(cx_ + r_ + 16, ly_ - 4, cx_ + r_ + 24, ly_ + 4, fill=pal_[i_ % len(pal_)], outline="")
                cv_.create_text(cx_ + r_ + 30, ly_, text="%s  %d" % (str(lab_)[:20], v_), anchor="w", fill=UI["text"], font=("Segoe UI", 8))
        cv_.create_oval(cx_ - r_ * 0.55, cy_ - r_ * 0.55, cx_ + r_ * 0.55, cy_ + r_ * 0.55, fill=UI["card"], outline="")
        cv_.create_text(cx_, cy_, text=str(int(tot_)), fill=UI["ink"], font=("Segoe UI", 11, "bold"))

    def _ic_line(cv_, pts_):
        cv_.delete("all")
        w_, h_ = max(cv_.winfo_width(), 200), max(cv_.winfo_height(), 100)
        if len(pts_) < 2:
            cv_.create_text(w_ / 2, h_ / 2, text="Needs snapshots from 2+ days" if pts_ else "No snapshots yet",
                            fill=UI["faint"], font=("Segoe UI", 9))
            return
        vals_ = [v for _, v in pts_]
        lo_, hi_ = min(vals_), max(vals_)
        span_ = (hi_ - lo_) or 1
        xs_ = [_px(14) + (w_ - _px(28)) * i / float(len(pts_) - 1) for i in range(len(pts_))]
        ys_ = [h_ - _px(22) - (h_ - _px(40)) * (v - lo_) / float(span_) for v in vals_]
        cv_.create_line(*sum(([x, y] for x, y in zip(xs_, ys_)), []), fill=UI["primary"], width=2, smooth=True)
        for x_, y_ in zip(xs_, ys_):
            cv_.create_oval(x_ - 2, y_ - 2, x_ + 2, y_ + 2, fill=UI["primary"], outline="")
        cv_.create_text(xs_[0], h_ - 8, text=pts_[0][0][5:], fill=UI["muted"], font=("Segoe UI", 7))
        cv_.create_text(xs_[-1], h_ - 8, text=pts_[-1][0][5:], fill=UI["muted"], font=("Segoe UI", 7))
        cv_.create_text(xs_[-1] - 4, ys_[-1] - 9, text="{:,}".format(vals_[-1]), anchor="e", fill=UI["ink"], font=("Segoe UI", 8, "bold"))

    def _ic_draw_charts():
        d_ = ic_state.get("dash")
        if not d_:
            return
        ch_ = d_["charts"]
        _ic_hbars(ic_canv["rules_by_fw"], ch_["rules_by_fw"], UI["primary"], lambda fw: _ic_drill("rules", {"firewalls": [fw]}))
        _ic_donut(ic_canv["vendor"], ch_["vendor"])
        _ic_hbars(ic_canv["dcdr"], ch_["dcdr"], "#7C3AED", lambda g: _ic_drill("rules", {"dcdr": g}))
        _ic_hbars(ic_canv["zero_by_fw"], ch_["zero_by_fw"], UI["bad"], lambda fw: _ic_drill("zero_hit", {"firewalls": [fw]}))
        _ic_hbars(ic_canv["opt_categories"], ch_["opt_categories"], UI["warn"], lambda c: _ic_drill_category(c))
        _ic_line(ic_canv["trend"], ch_.get("trend") or [])

    METRIC_FILTERS = {"rules": {}, "enabled": {"enabled": "Enabled"}, "disabled": {"enabled": "Disabled"}, "zero_hit": {"zero_hit": True}}

    def _ic_show_rows(title_, rows_, search_filters=None):
        ic_state["drill_rows"], ic_state["drill_title"], ic_state["drill_filters"] = rows_, title_, search_filters
        if ic_dtree["tv"] is not None:
            ic_dtree["tv"].master.destroy()
        hdr_ = (["Firewall Name", "Rule ID", "Rule Name", "Source", "Destination", "Service", "Hit Count", "Last Hit", "Rule Status", "RFC", "Last Updated"]
                if rows_ and "Match Reason" in rows_[0] else [c_ for c_ in (rows_[0].keys() if rows_ else ["(empty)"]) if not str(c_).startswith("_")])
        holder_ = tk.Frame(ic_dwrap, bg=UI["card"])
        holder_.pack(fill="both", expand=True)
        tv_ = _tree_table(holder_, tuple(hdr_), [140] * len(hdr_))
        tv_.configure(show="headings")
        make_sortable(tv_, tuple(hdr_))
        for i_, r_ in enumerate(rows_[:20000]):
            tv_.insert("", "end", values=tuple(r_.get(c_, "") for c_ in hdr_))
        ic_dtree["tv"] = tv_
        ic_dtitle.set("%s — %s row(s)%s" % (title_, "{:,}".format(len(rows_)), " (first 20,000 shown; export has all)" if len(rows_) > 20000 else ""))
        ic_dexp.configure(state="normal" if rows_ else "disabled")
        ic_dsearch.configure(state="normal" if search_filters is not None else "disabled")
        ic_nb.select(ic_drill_fr)

    def _ic_drill(metric_, extra_scope=None):
        d_ = ic_state.get("dash")
        if not d_:
            toast("Refresh first", "Press Refresh to load the dashboard.", "warn")
            return
        I_ = _intel_module()
        if extra_scope:
            sc_ = dict(_ic_scope(), **extra_scope)
            sub_ = I_.compute_dashboard(d_["index"], d_["opt_runs"], {}, {}, sc_)
            m_ = sub_["metrics"][metric_]
            title_ = "%s — %s" % (m_["label"], ", ".join("%s=%s" % (k, v if not isinstance(v, list) else ",".join(v)) for k, v in extra_scope.items()))
        else:
            sc_ = _ic_scope()
            m_ = d_["metrics"][metric_]
            title_ = m_["label"]
        if m_["value"] is None:
            messagebox.showinfo(m_["label"], "Not available: %s" % (m_["note"] or "no data for this metric in scope."))
            return
        sf_ = dict(METRIC_FILTERS[metric_], **sc_) if metric_ in METRIC_FILTERS else None
        _ic_show_rows("%s  •  source: %s" % (title_, m_["source"]), m_["rows"], sf_)

    def _ic_drill_category(cat_):
        d_ = ic_state.get("dash")
        rows_ = [dict(Firewall=fw_, **{k_: v_ for k_, v_ in (("Category", f_.get("category")), ("Rule ID", f_.get("rule_id") or f_.get("object", "")),
                                                              ("Rule Name", f_.get("rule_name", "")), ("Recommendation", f_.get("recommendation", "")),
                                                              ("Reason", f_.get("reason", "")), ("Review Status", f_.get("review_status", "")),
                                                              ("Analysis", run_["at"]))})
                 for fw_, run_ in d_["opt_runs"].items() if fw_ in d_["firewalls"] for f_ in run_["items"] if f_.get("category") == cat_]
        _ic_show_rows("Optimization findings: %s" % cat_, rows_)

    def _ic_open_search():
        f_ = ic_state.get("drill_filters")
        if f_ is not None:
            open_search_with(dict(f_), "index")

    def _ic_drill_export():
        rows_ = ic_state.get("drill_rows") or []
        p_ = _save_path("PolicyPulse_Intelligence_Drilldown_%s.xlsx" % _stamp())
        if not p_:
            return
        hdr_ = [c_ for c_ in rows_[0].keys() if not str(c_).startswith("_")] if rows_ else ["(empty)"]
        bk_ = Book()
        ws_ = bk_.sheet("Drill-down")
        title_block(ws_, ic_state.get("drill_title", "Drill-down"), ["Generated %s by %s from stored PolicyPulse/AlgoSec data (not real-time)." % (
            datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), _ov_user() or "operator")])
        table(ws_, 4, hdr_, [[r_.get(c_, "") for c_ in hdr_] for r_ in rows_] or [["(no rows)"]], [20] * len(hdr_))
        bk_.save(p_)
        toast("Drill-down exported", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))

    def _ic_report():
        d_ = ic_state.get("dash")
        if not d_:
            toast("Refresh first", "", "warn")
            return
        p_ = _save_path("PolicyPulse_Firewall_Intelligence_%s.xlsx" % _stamp())
        if p_:
            _intel_module().export_dashboard(d_, p_, _ov_user())
            toast("Intelligence report saved", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))

    def _decom_module():
        if in_state.get("decom") is None:
            import importlib.util as _ilu
            pth = os.path.join(tool_dir(), "fwaudit_decom.py")
            if not os.path.isfile(pth):
                raise AuditError("fwaudit_decom.py was not found next to the tool (%s)." % tool_dir())
            spec_ = _ilu.spec_from_file_location("fwaudit_decom", pth)
            mod_ = _ilu.module_from_spec(spec_)
            spec_.loader.exec_module(mod_)
            core_ = sys.modules.get(__name__)
            if core_ is None or not hasattr(core_, "run_audit"):
                import types as _types
                core_ = _types.SimpleNamespace(**globals())
            _register_module(mod_, core_)
            in_state["decom"] = mod_
        return in_state["decom"]

    def _inv_store():
        return _decom_module().InventoryStore(os.path.join(_as_data_root(), "inventory.json"))

    def _ic_sync(retry_failed=False):
        """Sync All Firewalls: the FULL firewall list is read again from AlgoSec, every firewall (or only the ones whose
        last sync failed) goes through the existing Daily-review pipeline, and the result is reconciled into the
        inventory store (new / updated / renamed / failed / missing, no duplicates). Read-only."""
        if as_state.get("client") is None:
            messagebox.showinfo("Sync", "Connect on AlgoSec Live first.")
            return
        try:
            D_ = _decom_module()
        except AuditError as e_:
            messagebox.showerror("Sync", str(e_))
            return
        store_ = _inv_store()
        failed_keys_ = set(r_["key"] for r_ in store_.failed())
        if retry_failed and not failed_keys_:
            toast("Nothing to retry", "No firewall failed in the last synchronization.", "ok")
            return
        if not messagebox.askyesno("Sync All Firewalls" if not retry_failed else "Retry failed firewalls",
                                   ("Read the complete firewall list from AlgoSec and fetch rules, objects and usage for %s now?\n\n"
                                    "Read-only API calls; this can take a while on large estates. The inventory, the dashboard and the "
                                    "search index update when it finishes.")
                                   % ("every firewall" if not retry_failed else "the %d firewall(s) whose last sync failed" % len(failed_keys_))):
            return
        m_, cl_, s_ = as_state["mod"], as_state["client"], _as_settings()

        def work(prog):
            started_ = datetime.datetime.now()
            prog(0, 3, "Reading the complete firewall list from AlgoSec")
            devs_all_ = cl_.devices()                  # fresh, complete inventory (firewalls only; exclusions are logged)
            devs_ = [d_ for d_ in devs_all_ if D_.InventoryStore.key_of(d_) in failed_keys_] if retry_failed else devs_all_
            prog(1, 3, "Synchronizing %d firewall(s)" % len(devs_))
            out_ = m_.run_daily(cl_, s_, devices=devs_, base_dir=tool_dir(), progress=_as_log, cfg=load_config()) if devs_ else \
                {"results": [], "errors": []}
            prog(2, 3, "Reconciling the inventory")
            st_ = store_.reconcile(devs_all_, out_["results"], out_["errors"], started=started_,
                                   note="retry failed" if retry_failed else "sync all")
            return devs_all_, out_, st_

        def done(r_):
            devs_all_, out_, st_ = r_
            as_state["devices"] = devs_all_
            if out_.get("review"):
                as_state["last"] = out_
            in_state["index"] = None
            cov_, _cnt = D_.coverage(store_, D_.latest_snapshots(os.path.join(_as_data_root(), "snapshots")))
            ok_n = sum(1 for c_ in cov_ if c_["status"] == D_.ST_OK)
            msg_ = ("Synchronization %s. %d firewall(s) available in AlgoSec; %d synchronized now, %d failed. %d new firewall(s) added, "
                    "%d existing record(s) updated / validated, %d renamed, %d missing from AlgoSec. Coverage: %d of %d available "
                    "firewalls have current policy data." % (
                        st_["status"].lower(), st_["available"], len(st_["synced_ok"]), len(st_["failed"]), len(st_["new"]),
                        len(st_["updated"]) + len(st_["unchanged"]), len(st_["renamed"]), len(st_["missing"]), ok_n, st_["available"]))
            _as_log(msg_)
            for n_, e_ in st_["failed"]:
                _as_log("Sync FAILED %s: %s" % (n_, e_[:200]))
            record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "FIREWALL_SYNC",
                                "SUCCESS" if not st_["failed"] else "PARTIAL", msg_[:400])
            ic_sync_v.set(_ic_sync_line())
            toast("Synchronization finished", msg_, "warn" if st_["failed"] else "ok", ms=15000,
                  action=("Sync details", lambda: _ic_sync_details()))
            _ic_refresh()
        _pg_run("icsync", work, done, "Synchronizing all firewalls from AlgoSec…", lambda i, n, t: ic_prog_v.set(t))

    def _ic_sync_line():
        try:
            D_ = _decom_module()
            store_ = _inv_store()
        except Exception:
            return ""
        h_ = (store_.data.get("history") or [{}])[-1]
        if not store_.data.get("firewalls"):
            return "Inventory: no synchronization yet — press Sync All Firewalls."
        cov_, _cnt = D_.coverage(store_, D_.latest_snapshots(os.path.join(_as_data_root(), "snapshots")))
        pres_ = len(store_.records(True))
        ok_n = sum(1 for c_ in cov_ if c_["status"] == D_.ST_OK)
        return ("Inventory: %d firewall(s) in AlgoSec at the last sync (%s) • %d with current policy data • %d without policy data • "
                "%d failed • status %s" % (pres_, h_.get("ended", "?"), ok_n,
                                           sum(1 for c_ in cov_ if c_["status"] == D_.ST_NO_POLICY),
                                           sum(1 for c_ in cov_ if c_["status"].startswith(D_.ST_FAILED)), h_.get("status", "?")))

    def _ic_sync_details():
        try:
            D_ = _decom_module()
            store_ = _inv_store()
        except AuditError as e_:
            messagebox.showerror("Sync details", str(e_))
            return
        cov_, _cnt = D_.coverage(store_, D_.latest_snapshots(os.path.join(_as_data_root(), "snapshots")))
        h_ = (store_.data.get("history") or [{}])[-1]
        top_ = tk.Toplevel(root)
        top_.title("Firewall synchronization")
        top_.configure(bg=UI["bg"])
        top_.geometry("%dx%d" % (_px(1100), _px(620)))
        mc_, mi_ = make_card(top_, "Synchronization coverage (from actual data)")
        mc_.pack(fill="x", padx=10, pady=(10, 6))
        pres_ = len(store_.records(True))
        ok_n = sum(1 for c_ in cov_ if c_["status"] == D_.ST_OK)
        metrics_ = [("Firewalls available in AlgoSec (last sync)", h_.get("retrieved", pres_)),
                    ("Firewalls in the PolicyPulse inventory", pres_),
                    ("Firewalls with current policy data", ok_n),
                    ("Newly discovered (last sync)", h_.get("new", 0)), ("Existing records updated (last sync)", h_.get("updated", 0)),
                    ("Renamed (last sync)", h_.get("renamed", 0)), ("Missing from AlgoSec (last sync)", h_.get("missing", 0)),
                    ("Failed (last sync)", h_.get("failed", 0)), ("Duplicates merged (last sync)", h_.get("duplicates_merged", 0)),
                    ("Synchronization status", h_.get("status", "no sync yet")),
                    ("Last synchronization", "%s → %s" % (h_.get("started", "?"), h_.get("ended", "?"))),
                    ("Synchronization coverage", "%d of %d available firewalls synchronized with current policy data" % (
                        ok_n, h_.get("retrieved", pres_)))]
        mt_ = ttk.Treeview(mi_, columns=("Metric", "Value"), show="headings", height=len(metrics_))
        mt_.heading("Metric", text="Metric")
        mt_.heading("Value", text="Value")
        mt_.column("Metric", width=_px(330), anchor="w")
        mt_.column("Value", width=_px(560), anchor="w")
        for k_, v_ in metrics_:
            mt_.insert("", "end", values=(k_, v_))
        mt_.pack(fill="x")
        fc_, fi_ = make_card(top_, "Firewalls")
        fc_.pack(fill="both", expand=True, padx=10, pady=(0, 6))
        cols_ = ("Firewall", "IP", "Vendor", "Policy Data Status", "Rules", "Snapshot", "Last Sync", "Last Error")
        ft_ = ttk.Treeview(fi_, columns=cols_, show="headings")
        for c_, w_ in zip(cols_, (170, 105, 110, 330, 55, 130, 130, 300)):
            ft_.heading(c_, text=c_)
            ft_.column(c_, width=_px(w_), anchor="w")
        make_sortable(ft_, cols_)
        ft_.tag_configure("bad", background=UI["bad_soft"])
        ft_.tag_configure("warn", background=UI["warn_soft"])
        for c_ in cov_:
            tg_ = ("bad",) if c_["status"].startswith(D_.ST_FAILED) else (("warn",) if c_["status"] != D_.ST_OK else ())
            ft_.insert("", "end", tags=tg_, values=(c_["firewall"], c_["ip"], c_["brand"], c_["status"], c_["rules"], c_["snapshot_at"][:16],
                                                     c_["last_sync"][:16], c_["error"][:160]))
        ft_.pack(fill="both", expand=True)
        br_ = tk.Frame(top_, bg=UI["bg"])
        br_.pack(fill="x", padx=10, pady=(0, 10))
        ttk.Button(br_, text="Retry failed firewalls", command=lambda: (top_.destroy(), _ic_sync(retry_failed=True))).pack(side="left")
        ttk.Button(br_, text="Close", command=top_.destroy).pack(side="right")

    def _ic_optimize():
        if as_state.get("client") is None:
            messagebox.showinfo("Optimization", "Connect on AlgoSec Live first.")
            return
        d_ = ic_state.get("dash")
        fws_ = set(d_["firewalls"]) if d_ else set()
        select_page("aopt")
        t_ = ao_pick["tree"]
        ids_ = [d_x["tree"] for d_x in as_state["devices"] if d_x["display"] in fws_ and t_.exists(d_x["tree"])]
        if ids_:
            t_.selection_set(ids_)
        toast("Firewalls selected", "%d firewall(s) from the dashboard scope are selected. Press Retrieve optimization." % len(ids_), "ok")

    def _ic_conn_changed():
        if as_state.get("snapshots_changed"):
            in_state["index"] = None

    as_state["listeners"].append(_ic_conn_changed)

    # =========================================================================
    # OPERATIONS: ONLINE IP DECOMMISSION (engine: fwaudit_decom.py, read-only, no network)
    # =========================================================================
    p_od = pages["ondecom"]
    od_state = {"res": None}
    od_in_card, od_in = make_card(p_od, "1  IP addresses to decommission")
    od_in_card.pack(fill="x", pady=(0, 6))
    od_in.columnconfigure(0, weight=1)
    tk.Label(od_in, text="One IP per line (or separated by comma / space). IPv4 and IPv6. Paste 25 or more at once, or import a .txt / "
                         ".csv / .xlsx list. Searched in the synchronized AlgoSec policy data of every firewall — read-only.",
             bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8), anchor="w", justify="left").grid(row=0, column=0, columnspan=2, sticky="w")
    od_box = tk.Text(od_in, height=6, wrap="word", font=("Consolas", 9), bg="#F8FAFC", fg="#0B1220", relief="solid", bd=1)
    od_box.grid(row=1, column=0, sticky="ew", pady=(4, 4))
    od_btns = tk.Frame(od_in, bg=UI["card"])
    od_btns.grid(row=1, column=1, sticky="nw", padx=(8, 0), pady=(4, 4))
    od_run_btn = ttk.Button(od_btns, text="▶  Analyze IP Dependencies", style="DXC.TButton")
    od_run_btn.pack(fill="x")
    od_imp_btn = ttk.Button(od_btns, text="Import IP list…")
    od_imp_btn.pack(fill="x", pady=(4, 0))
    od_exp_btn = ttk.Button(od_btns, text="⬇ Excel report", state="disabled")
    od_exp_btn.pack(fill="x", pady=(4, 0))
    ttk.Button(od_btns, text="Clear", command=lambda: (od_box.delete("1.0", "end"), od_check())).pack(fill="x", pady=(4, 0))
    od_chk_v = tk.StringVar(value="Paste the IPs to decommission.")
    tk.Label(od_in, textvariable=od_chk_v, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 8, "bold"), anchor="w", justify="left").grid(
        row=2, column=0, columnspan=2, sticky="w")
    od_res_card, od_res = make_card(p_od, "2  Firewall rules that contain the submitted IPs")
    od_res_card.pack(fill="both", expand=True)
    od_bar = tk.Frame(od_res, bg=UI["card"])
    od_bar.pack(fill="x", pady=(0, 4))
    od_q = tk.StringVar()
    od_loc = tk.StringVar(value="All locations")
    tk.Label(od_bar, text="Match location", bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8, "bold")).pack(side="left")
    ttk.Combobox(od_bar, textvariable=od_loc, state="readonly", width=24,
                 values=["All locations", "SOURCE", "DESTINATION", "SOURCE AND DESTINATION"]).pack(side="left", padx=(4, 10))
    tk.Label(od_bar, text="🔍", bg=UI["card"], fg=UI["muted"]).pack(side="left")
    ttk.Entry(od_bar, textvariable=od_q).pack(side="left", fill="x", expand=True, padx=(4, 0))
    od_cols = ("Submitted IP", "Firewall", "Firewall IP", "Rule Name", "Rule ID", "Source", "Destination", "Service / Port",
               "IP Match Location", "Matched Through", "Action Required")
    od_wrap = tk.Frame(od_res, bg=UI["card"])
    od_wrap.pack(fill="both", expand=True)
    od_tree = ttk.Treeview(od_wrap, columns=od_cols, show="headings", selectmode="extended")
    for c_, w_ in zip(od_cols, (105, 130, 100, 150, 80, 170, 170, 130, 150, 190, 380)):
        od_tree.heading(c_, text=c_)
        od_tree.column(c_, width=_px(w_), anchor="w")
    make_sortable(od_tree, od_cols)
    od_tree.tag_configure("both", background=UI["bad_soft"])
    od_tree.tag_configure("src", background=UI["warn_soft"])
    od_sy = ttk.Scrollbar(od_wrap, orient="vertical", command=od_tree.yview)
    od_sx = ttk.Scrollbar(od_wrap, orient="horizontal", command=od_tree.xview)
    od_tree.configure(yscrollcommand=od_sy.set, xscrollcommand=od_sx.set)
    od_sy.pack(side="right", fill="y")
    od_sx.pack(side="bottom", fill="x")
    od_tree.pack(side="left", fill="both", expand=True)
    od_sum_v = tk.StringVar(value="")
    od_sum_lbl = tk.Label(od_res, textvariable=od_sum_v, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 8), anchor="w", justify="left")
    od_sum_lbl.pack(fill="x", pady=(4, 0))
    od_sum_lbl.bind("<Configure>", lambda e: od_sum_lbl.configure(wraplength=max(_px(200), e.width - 6)))

    def od_check(*_):
        try:
            p_ = _decom_module().parse_ip_input(od_box.get("1.0", "end"))
        except AuditError as e_:
            od_chk_v.set(str(e_))
            return None
        txt_ = "%d IP(s) ready" % len(p_["ips"])
        if p_["duplicates"]:
            txt_ += " • %d duplicate(s) ignored" % len(p_["duplicates"])
        if p_["invalid"]:
            txt_ += " • %d invalid: %s" % (len(p_["invalid"]), "; ".join("%s (%s)" % (t_, w_) for t_, w_ in p_["invalid"][:4]))
        od_chk_v.set(txt_ if p_["total"] else "Paste the IPs to decommission.")
        return p_
    od_box.bind("<KeyRelease>", lambda _e: od_check())
    od_box.bind("<<Paste>>", lambda _e: root.after(50, od_check))

    def od_render(*_):
        od_tree.delete(*od_tree.get_children())
        res_ = od_state["res"]
        if not res_:
            return
        q_, l_ = od_q.get().strip().lower(), od_loc.get()
        for i_, m_ in enumerate(res_["matches"]):
            if l_ != "All locations" and m_["location"] != l_:
                continue
            vals_ = (m_["ip"], m_["firewall"], m_["fw_ip"], m_["rule_name"], m_["rule_id"], m_["source"], m_["destination"], m_["service"],
                     m_["location"], "; ".join(x_ for x_ in (("Source: " + m_["src_how"]) if m_["src_how"] else "",
                                                             ("Destination: " + m_["dst_how"]) if m_["dst_how"] else "") if x_),
                     m_["action"])
            if q_ and not any(q_ in str(v_).lower() for v_ in vals_):
                continue
            od_tree.insert("", "end", iid=str(i_), values=vals_,
                           tags=("both",) if m_["location"].startswith("SOURCE AND") else (("src",) if m_["location"] == "SOURCE" else ()))
    od_q.trace_add("write", od_render)
    od_loc.trace_add("write", od_render)

    def od_import():
        p_ = filedialog.askopenfilename(filetypes=[("IP list", "*.txt *.csv *.xlsx *.xlsm"), ("All files", "*.*")])
        if not p_:
            return
        try:
            txt_ = _decom_module().read_ip_file(p_)
        except Exception as e_:
            messagebox.showerror("Import IP list", "Could not read %s: %s" % (os.path.basename(p_), e_))
            return
        pr_ = _decom_module().parse_ip_input(txt_)
        od_box.delete("1.0", "end")
        od_box.insert("1.0", "\n".join(pr_["ips"]))
        od_check()
        toast("IP list imported", "%d IP(s) from %s%s." % (len(pr_["ips"]), os.path.basename(p_),
                                                           ("; %d other cell(s) were not IPs" % len(pr_["invalid"])) if pr_["invalid"] else ""), "ok")

    def od_run():
        try:
            D_ = _decom_module()
        except AuditError as e_:
            messagebox.showerror("Online IP Decommission", str(e_))
            return
        p_ = od_check()
        if not p_ or not p_["ips"]:
            messagebox.showinfo("Online IP Decommission", "Enter at least one valid IP address.")
            return
        txt_ = od_box.get("1.0", "end")
        snap_root_ = os.path.join(_as_data_root(), "snapshots")

        def work(prog):
            prog(0, 2, "Loading the synchronized policy data")
            snaps_ = D_.latest_snapshots(snap_root_)
            cov_, _cnt = D_.coverage(_inv_store(), snaps_)
            prog(1, 2, "Searching %d firewall(s) for %d IP(s)" % (len(snaps_), len(p_["ips"])))
            return D_.analyze(txt_, snaps_, cov_)

        def done(res_):
            od_state["res"] = res_
            od_exp_btn.configure(state="normal")
            od_check()                      # back to the input check (the progress text overwrote it)
            od_render()
            sm_ = res_["summary"]
            not_s_ = [c_["firewall"] for c_ in res_["coverage"] if not c_["searched"]]
            od_sum_v.set(("%d IP(s) analysed: %d with firewall dependencies in %d rule(s) on %d firewall(s) (source %d, destination %d, both %d); "
                          "%d NOT FOUND in the available policy data. Searched %d firewall(s) / %d rule(s).%s%s  Advisory only — every change "
                          "needs an approved RFC.") % (
                sm_["Unique IPs submitted"], sm_["IPs with firewall dependencies"], sm_["Total matching firewall rules"],
                sm_["Total affected firewalls"], sm_["Source matches"], sm_["Destination matches"], sm_["Source and Destination matches"],
                sm_["IPs without matching firewall rules"], sm_["Firewalls searched (policy data available)"], sm_["Rules searched"],
                ("  NOT searched (no policy data): %s." % ", ".join(not_s_[:6])) if not_s_ else "",
                ("  %d address entr(ies) are unresolved object names — not checked." % sm_["Unresolved object entries (not checked)"])
                if sm_["Unresolved object entries (not checked)"] else ""))
            record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ONLINE_IP_DECOMMISSION", "SUCCESS",
                                "%d IP(s), %d dependency row(s), %d not found" % (sm_["Unique IPs submitted"], len(res_["matches"]),
                                                                                  len(res_["not_found"])))
            if not res_["coverage"] and not sm_["Firewalls searched (policy data available)"]:
                toast("No policy data yet", "Run Sync All Firewalls (Firewall Intelligence) or a Daily review first.", "warn")
        _pg_run("ondecom", work, done, "Analyzing IP dependencies…", lambda i, n, t: od_chk_v.set(t))

    def od_export():
        res_ = od_state["res"]
        if not res_:
            return
        p_ = _save_path("PolicyPulse_IP_Decommission_%s.xlsx" % _stamp())
        if not p_:
            return
        with _provenance(None):
            _decom_module().write_report(res_, p_, _ov_user(), source_label=_mode_provenance())
        record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ONLINE_IP_DECOMMISSION_EXPORT", "SUCCESS",
                            os.path.basename(p_))
        toast("IP Decommission report saved", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))

    od_run_btn.configure(command=od_run)
    od_imp_btn.configure(command=od_import)
    od_exp_btn.configure(command=od_export)

    # =========================================================================
    # PHASE 2: ADVANCED ALGOSEC ANALYSIS (engine: fwaudit_analysis.py, no network)
    # =========================================================================
    an_state = {"mod": None, "res": None, "notes": None, "cat": None, "rows": [], "cmp": None}

    def _analysis_module():
        if an_state["mod"] is None:
            import importlib.util as _ilu
            pth = os.path.join(tool_dir(), "fwaudit_analysis.py")
            if not os.path.isfile(pth):
                raise AuditError("fwaudit_analysis.py was not found next to the tool (%s)." % tool_dir())
            spec_ = _ilu.spec_from_file_location("fwaudit_analysis", pth)
            mod_ = _ilu.module_from_spec(spec_)
            spec_.loader.exec_module(mod_)
            core_ = sys.modules.get(__name__)
            if core_ is None or not hasattr(core_, "run_audit"):
                import types as _types
                core_ = _types.SimpleNamespace(**globals())
            _register_module(mod_, core_)
            an_state["mod"] = mod_
        return an_state["mod"]

    p_an = pages["adv"]
    an_banner = _conn_banner(p_an)
    an_top = tk.Frame(p_an, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"], padx=10, pady=6)
    an_top.pack(fill="x", pady=(0, 8))
    anv = {"fw": tk.StringVar(value="All"), "dcdr": tk.StringVar(value="All"), "group": tk.StringVar(value="All")}
    an_cb = {}
    for k_, lab_, w_ in (("fw", "Firewall", 20), ("group", "Group", 14), ("dcdr", "DC / DR", 12)):
        tk.Label(an_top, text=lab_, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 4))
        an_cb[k_] = ttk.Combobox(an_top, textvariable=anv[k_], state="readonly", width=w_,
                                 values=["All", "DC", "DR", "Unclassified"] if k_ == "dcdr" else ["All"])
        an_cb[k_].pack(side="left", padx=(0, 10))
    an_run = ttk.Button(an_top, text="▶  Run analysis", style="DXC.TButton")
    an_run.pack(side="left", padx=(6, 4))
    an_fetch = ttk.Button(an_top, text="Fetch AlgoSec evidence…")
    an_fetch.pack(side="left", padx=4)
    an_exp = ttk.Button(an_top, text="⬇ Export", state="disabled")
    an_exp.pack(side="right")
    an_prog_v = tk.StringVar(value="")
    tk.Label(an_top, textvariable=an_prog_v, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8)).pack(side="right", padx=8)
    an_info = tk.StringVar(value="Analysis uses the stored AlgoSec snapshots (PolicyPulse) and the latest AlgoSec Optimization runs. Press Run analysis.")
    an_info_lbl = tk.Label(p_an, textvariable=an_info, bg=UI["bg"], fg=UI["muted"], font=("Segoe UI", 8), anchor="w", justify="left")
    an_info_lbl.pack(fill="x", pady=(0, 6))
    an_info_lbl.bind("<Configure>", lambda e: an_info_lbl.configure(wraplength=max(_px(300), e.width - 8)))

    an_pw = ttk.PanedWindow(p_an, orient="horizontal")
    an_pw.pack(fill="both", expand=True)
    an_left = tk.Frame(an_pw, bg=UI["bg"])
    an_right = tk.Frame(an_pw, bg=UI["bg"])
    an_pw.add(an_left, weight=1)
    an_pw.add(an_right, weight=4)
    an_ccard, an_cin = make_card(an_left, "Analysis categories")
    an_ccard.pack(fill="both", expand=True, padx=(0, 6))
    an_cats = ttk.Treeview(an_cin, columns=("Category", "Findings", "High"), show="headings", selectmode="browse", height=9)
    for c_, w_ in zip(("Category", "Findings", "High"), (150, 55, 40)):
        an_cats.heading(c_, text=c_)
        an_cats.column(c_, width=w_, anchor="w" if c_ == "Category" else "center")
    an_cats.tag_configure("hist", foreground=UI["primary_hover"])
    an_cats.pack(fill="both", expand=True)
    tk.Label(an_cin, text="Policy search → Global Firewall Search page", bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 8, "bold"),
             cursor="hand2", anchor="w").pack(fill="x", pady=(6, 0))
    an_cin.winfo_children()[-1].bind("<Button-1>", lambda _e: select_page("gsearch"))
    an_notes = tk.StringVar(value="")
    tk.Label(an_cin, textvariable=an_notes, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8), anchor="w", justify="left",
             wraplength=_px(240)).pack(fill="x", pady=(6, 0))

    # findings view
    an_find = tk.Frame(an_right, bg=UI["bg"])
    an_vpw = ttk.PanedWindow(an_find, orient="vertical")
    an_vpw.pack(fill="both", expand=True)
    an_rcard, an_rin = make_card(an_vpw, "Findings")
    an_dcard, an_din = make_card(an_vpw, "Evidence & recommendation")
    an_vpw.add(an_rcard, weight=3)
    an_vpw.add(an_dcard, weight=2)
    an_fb = tk.Frame(an_rin, bg=UI["card"])
    an_fb.pack(fill="x", pady=(0, 6))
    anf = {"prio": tk.StringVar(value="All priorities"), "src": tk.StringVar(value="All sources"), "q": tk.StringVar()}
    ttk.Combobox(an_fb, textvariable=anf["prio"], state="readonly", width=14,
                 values=["All priorities", "High", "Medium", "Low"]).pack(side="left")
    ttk.Combobox(an_fb, textvariable=anf["src"], state="readonly", width=22,
                 values=["All sources", "AlgoSec", "PolicyPulse", "Both (agree)"]).pack(side="left", padx=6)
    tk.Label(an_fb, text="🔍", bg=UI["card"], fg=UI["muted"]).pack(side="left")
    ttk.Entry(an_fb, textvariable=anf["q"]).pack(side="left", fill="x", expand=True, padx=(4, 0))
    an_ab = tk.Frame(an_rin, bg=UI["card"])
    an_ab.pack(fill="x", pady=(0, 6))
    tk.Label(an_ab, text="Review selected:", bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 4))
    for txt_, st_ in (("✓ Approve", "Approved"), ("✗ Reject", "Rejected"), ("↺ Pending", "Pending Review")):
        ttk.Button(an_ab, text=txt_, command=lambda s_=st_: _review_selected(_an_sel(), s_, _an_render)).pack(side="left", padx=2)
    ttk.Button(an_ab, text="Open rule in Global Search", command=lambda: _an_to_search()).pack(side="right")
    AN_COLS = ("Priority", "Firewall", "Rule No.", "Rule", "Finding", "Related", "Hits", "Confidence", "Source", "Review")
    an_tree = _tree_table(an_rin, AN_COLS, (60, 110, 60, 150, 190, 130, 55, 150, 170, 95))
    an_tree.configure(show="headings")
    make_sortable(an_tree, AN_COLS)
    for tg_, bg_ in (("High", UI["bad_soft"]), ("Medium", UI["warn_soft"]), ("Approved", UI["ok_soft"]), ("Rejected", "#F3F4F6")):
        an_tree.tag_configure(tg_, background=bg_)
    an_det = tk.Text(an_din, wrap="word", bg=UI["card"], fg=UI["text"], relief="flat", font=("Segoe UI", 9), height=8)
    an_det.pack(fill="both", expand=True)
    for tg_, kw_ in (("h", {"font": ("Segoe UI", 10, "bold"), "foreground": UI["ink"]}), ("k", {"font": ("Segoe UI", 9, "bold"), "foreground": UI["muted"]}),
                     ("rec", {"font": ("Segoe UI", 9, "bold"), "foreground": UI["primary_hover"]}), ("mono", {"font": ("Consolas", 9)})):
        an_det.tag_configure(tg_, **kw_)

    # policy change history view
    an_hist = tk.Frame(an_right, bg=UI["bg"])
    an_hcard, an_hin = make_card(an_hist, "Policy change history — compare two stored AlgoSec snapshots")
    an_hcard.pack(fill="both", expand=True)
    an_hb = tk.Frame(an_hin, bg=UI["card"])
    an_hb.pack(fill="x", pady=(0, 6))
    anh = {"fw": tk.StringVar(), "a": tk.StringVar(), "b": tk.StringVar()}
    an_hcb = {}
    for k_, lab_, w_ in (("fw", "Firewall", 22), ("a", "From", 12), ("b", "To", 12)):
        tk.Label(an_hb, text=lab_, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 4))
        an_hcb[k_] = ttk.Combobox(an_hb, textvariable=anh[k_], state="readonly", width=w_)
        an_hcb[k_].pack(side="left", padx=(0, 10))
    ttk.Button(an_hb, text="Compare", style="DXC.TButton", command=lambda: _an_compare()).pack(side="left")
    an_hsum = tk.StringVar(value="Choose a firewall and two snapshot dates. Snapshots are stored by each Daily review sync on AlgoSec Live.")
    tk.Label(an_hin, textvariable=an_hsum, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x", pady=(0, 6))
    H_COLS = ("Change", "Rule No.", "Rule ID", "Rule Name", "Field", "Before", "After")
    an_htree = _tree_table(an_hin, H_COLS, (120, 55, 90, 130, 80, 250, 250))
    an_htree.configure(show="headings")
    make_sortable(an_htree, H_COLS)
    for tg_, bg_ in (("Added", UI["ok_soft"]), ("Removed", UI["bad_soft"]), ("Modified", UI["warn_soft"])):
        an_htree.tag_configure(tg_, background=bg_)
    an_find.pack(fill="both", expand=True)
    HIST_CAT = "Policy Change History"

    def _an_scope_fws(idx_):
        I_ = _intel_module()
        return [fw_ for fw_, fi_ in idx_.firewalls.items()
                if (anv["fw"].get() in ("", "All") or fw_ == anv["fw"].get())
                and (anv["group"].get() in ("", "All") or (fi_["group"] or fi_["tab"]) == anv["group"].get())
                and (anv["dcdr"].get() in ("", "All") or fi_["dcdr"] == anv["dcdr"].get())]

    def _an_run():
        A_, I_ = _analysis_module(), _intel_module()

        def work(prog):
            prog(0, 3, "Loading PolicyPulse index")
            idx_ = _get_index()
            if not idx_.rules:
                raise AuditError("No stored AlgoSec snapshots yet. Run 'Daily review (sync + diff)' on AlgoSec Live first.")
            fws_ = _an_scope_fws(idx_)
            if not fws_:
                raise AuditError("No firewall matches the scope.")
            prog(1, 3, "Loading AlgoSec optimization runs")
            opt_ = I_.latest_runs(os.path.join(_as_data_root(), "optimization", "runs"), "optimization")
            prog(2, 3, "Analysing %d firewall(s)" % len(fws_))
            res_, notes_ = A_.run_analysis(idx_, opt_, _snap_root(), fws_)
            prog(3, 3, "Done")
            return idx_, res_, notes_, fws_

        def done(r_):
            idx_, res_, notes_, fws_ = r_
            store_, trail_ = _rv_store()
            for v_ in res_.values():
                store_.apply(v_)
            an_state.update(res=res_, notes=notes_, fws=fws_)
            fresh_ = I_.freshness(idx_)
            trail_.add("analysis_run", _ov_user(), "", "", {"kind": "advanced_analysis", "firewalls": fws_,
                                                             "counts": dict((k_, len(v_)) for k_, v_ in res_.items())})
            an_cb["fw"].configure(values=["All"] + sorted(idx_.firewalls))
            an_cb["group"].configure(values=["All"] + sorted(set((fi_["group"] or fi_["tab"]) for fi_ in idx_.firewalls.values())))
            an_hcb["fw"].configure(values=sorted(idx_.firewalls))
            if not anh["fw"].get() and fws_:
                anh["fw"].set(fws_[0])
                _an_hist_dates()
            an_info.set("Scope: %d firewall(s).  PolicyPulse analysis of AlgoSec snapshots %s .. %s.  AlgoSec evidence from optimization runs for: %s.%s  Not evaluated (unresolved objects / negation): %s duplicate, %s shadow checks.  Analysed %s." % (
                len(fws_), fresh_["oldest"] or "?", fresh_["newest"] or "?", ", ".join(notes_["algosec_firewalls"]) or "none",
                ("  No AlgoSec run yet for: %s (use Fetch AlgoSec evidence)." % ", ".join(notes_["missing_algosec"][:6])) if notes_["missing_algosec"] else "",
                notes_["not_evaluated"]["duplicates"], notes_["not_evaluated"]["shadowed"], notes_["analyzed_at"]))
            _an_cats_render()
            an_exp.configure(state="normal")
            record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "ADVANCED_ANALYSIS", "SUCCESS",
                                "; ".join("%s %d" % (k_, len(v_)) for k_, v_ in res_.items())[:280])
            toast("Analysis complete", "%d finding(s) across %d firewall(s)." % (sum(len(v_) for v_ in res_.values()), len(fws_)), "ok")
        _pg_run("adv", work, done, "Running advanced analysis…", lambda i, n, t: an_prog_v.set(("%s (%d/%d)" % (t, i, n)) if n else t))

    def _an_cats_render():
        res_ = an_state.get("res") or {}
        sel_ = an_state.get("cat")
        an_cats.delete(*an_cats.get_children())
        for c_, v_ in res_.items():
            an_cats.insert("", "end", iid=c_, values=(c_, len(v_), sum(1 for f_ in v_ if f_["priority"] == "High")))
        an_cats.insert("", "end", iid=HIST_CAT, values=(HIST_CAT, "", ""), tags=("hist",))
        nt_ = an_state.get("notes") or {}
        an_notes.set("Sources per row: AlgoSec, PolicyPulse, or both (agree). PolicyPulse checks compare actual normalised policy values — never names.")
        if sel_ and an_cats.exists(sel_):
            an_cats.selection_set(sel_)
        elif res_:
            an_cats.selection_set(next(iter(res_)))

    def _an_cat_changed(_e=None):
        s_ = an_cats.selection()
        if not s_:
            return
        an_state["cat"] = s_[0]
        if s_[0] == HIST_CAT:
            an_find.pack_forget()
            an_hist.pack(fill="both", expand=True)
            return
        an_hist.pack_forget()
        an_find.pack(fill="both", expand=True)
        _an_render()

    an_cats.bind("<<TreeviewSelect>>", _an_cat_changed)

    def _an_render(*_):
        res_ = an_state.get("res") or {}
        cat_ = an_state.get("cat")
        an_tree.delete(*an_tree.get_children())
        if not cat_ or cat_ not in res_:
            return
        pr_, sr_, q_ = anf["prio"].get(), anf["src"].get(), anf["q"].get().strip().lower()
        an_state["rows"] = []
        for f_ in res_[cat_]:
            if pr_ in ("High", "Medium", "Low") and f_["priority"] != pr_:
                continue
            ds_ = f_["data_source"]
            if sr_ == "AlgoSec" and ("AlgoSec" not in ds_ or "PolicyPulse" in ds_):
                continue
            if sr_ == "PolicyPulse" and ("PolicyPulse" not in ds_ or "+ AlgoSec" in ds_):
                continue
            if sr_ == "Both (agree)" and " + " not in ds_:
                continue
            if q_ and q_ not in " ".join(str(f_.get(k_, "")) for k_ in ("firewall", "rule_id", "rule_name", "source", "destination",
                                                                          "service", "explanation", "object")).lower():
                continue
            i_ = len(an_state["rows"])
            an_state["rows"].append(f_)
            rel_ = ", ".join(str(r_.get("rule_num") or r_.get("rule_id")) for r_ in f_["related"][:4])
            tg_ = (f_["review_status"],) if f_["review_status"] in ("Approved", "Rejected") else ((f_["priority"],) if f_["priority"] in ("High", "Medium") else ())
            an_tree.insert("", "end", iid=str(i_), tags=tg_, values=(
                f_["priority"] or "-", f_["firewall"], f_["rule_num"] or "-", f_["rule_name"] or f_.get("object", "") or f_["rule_id"],
                f_.get("relation") or f_.get("pattern") or f_.get("risk_category") or f_["explanation"][:60],
                rel_ or "-", f_["hits"], f_["confidence"], ds_.replace("PolicyPulse analysis of AlgoSec snapshot", "PolicyPulse")[:60],
                f_["review_status"]))
        an_det.configure(state="normal")
        an_det.delete("1.0", "end")
        an_det.insert("end", "%d finding(s) shown in %s." % (len(an_state["rows"]), cat_), "k")
        an_det.configure(state="disabled")

    for v_ in anf.values():
        v_.trace_add("write", _an_render)

    def _an_sel():
        return [an_state["rows"][int(i_)] for i_ in an_tree.selection()]

    def _an_detail(_e=None):
        s_ = _an_sel()
        an_det.configure(state="normal")
        an_det.delete("1.0", "end")
        if s_:
            f_ = s_[0]
            an_det.insert("end", "%s  •  %s  •  rule %s %s\n" % (f_["category"], f_["firewall"], f_["rule_num"] or f_["rule_id"],
                                                                f_["rule_name"] or f_.get("object", "")), "h")
            an_det.insert("end", "Evidence: ", "k")
            an_det.insert("end", f_["explanation"] + "\n")
            an_det.insert("end", "Recommendation: ", "k")
            an_det.insert("end", f_["recommendation"] + "\n", "rec")
            an_det.insert("end", "\nThis rule      ", "k")
            an_det.insert("end", "%s → %s : %s  [%s, %s, hits %s]\n" % (f_["source"] or "N/A", f_["destination"] or "N/A", f_["service"] or "N/A",
                                                                       f_["action"] or "N/A", f_["status"], f_["hits"]), "mono")
            for r_ in f_["related"]:
                an_det.insert("end", "%-15s" % (r_.get("relation") or "Related")[:15], "k")
                an_det.insert("end", "rule %s %s  %s → %s : %s  [%s]\n" % (r_.get("rule_num") or r_.get("rule_id"), r_.get("rule_name", ""),
                                                                         r_.get("source") or "N/A", r_.get("destination") or "N/A",
                                                                         r_.get("service") or "N/A", r_.get("action") or "N/A"), "mono")
            an_det.insert("end", "\nProvenance: ", "k")
            an_det.insert("end", "%s  •  policy data %s  •  %scollection period %s  •  analysed %s  •  confidence %s\n" % (
                f_["data_source"], f_["policy_at"] or "N/A", "", f_["period"] or "N/A", f_["analyzed_at"], f_["confidence"]))
            an_det.insert("end", "Review: ", "k")
            an_det.insert("end", "%s%s%s" % (f_["review_status"], (" by %s at %s" % (f_["reviewed_by"], f_["reviewed_at"])) if f_.get("reviewed_by") else "",
                                             ("  —  " + f_["remarks"]) if f_.get("remarks") else ""))
        an_det.configure(state="disabled")

    an_tree.bind("<<TreeviewSelect>>", _an_detail)

    def _an_to_search():
        s_ = _an_sel()
        if s_ and s_[0]["rule_id"]:
            open_search_with({"firewalls": [s_[0]["firewall"]], "rule_id": s_[0]["rule_id"]}, "index")

    def _an_hist_dates(*_):
        A_ = _analysis_module()
        ds_ = A_.snapshot_dates_for(_snap_root(), anh["fw"].get()) if anh["fw"].get() else []
        an_hcb["a"].configure(values=ds_)
        an_hcb["b"].configure(values=ds_)
        if len(ds_) >= 2:
            anh["a"].set(ds_[-2])
            anh["b"].set(ds_[-1])
        elif ds_:
            anh["a"].set(ds_[0])
            anh["b"].set(ds_[0])
        an_hsum.set(("%d stored snapshot(s) of %s." % (len(ds_), anh["fw"].get())) if ds_ else "No stored snapshots for this firewall.")

    an_hcb["fw"].bind("<<ComboboxSelected>>", _an_hist_dates)

    def _an_compare():
        A_ = _analysis_module()
        try:
            c_ = A_.compare_snapshots(_snap_root(), anh["fw"].get(), anh["a"].get(), anh["b"].get())
        except (ValueError, OSError) as e_:
            messagebox.showwarning("Policy comparison", str(e_))
            return
        an_state["cmp"] = c_
        an_htree.delete(*an_htree.get_children())
        for r_ in c_["rows"]:
            an_htree.insert("", "end", tags=(r_["Change"].split(" ")[0],), values=tuple(r_[k_] for k_ in ("Change", "Rule No.", "Rule ID", "Rule Name",
                                                                                                         "Field", "Before", "After")))
        an_hsum.set("%s: %d → %d rules  •  %d added, %d removed, %d modified  •  snapshots %s → %s (stored AlgoSec data)" % (
            c_["firewall"], c_["rules_before"], c_["rules_after"], c_["added"], c_["removed"], c_["modified"], c_["from_at"], c_["to_at"]))
        an_exp.configure(state="normal")

    def _an_export():
        A_ = _analysis_module()
        p_ = _save_path("PolicyPulse_Advanced_Analysis_%s.xlsx" % _stamp())
        if not p_:
            return
        A_.export_analysis(an_state.get("res") or collections.OrderedDict(), an_state.get("notes") or
                           {"not_evaluated": {"duplicates": 0, "shadowed": 0}, "algosec_firewalls": [], "missing_algosec": []},
                           p_, _ov_user(), an_state.get("cmp"))
        _rv_store()[1].add("export_analysis", _ov_user(), "", "", {"path": p_})
        toast("Analysis exported", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))

    def _an_fetch():
        cl_ = as_state.get("client")
        if cl_ is None:
            messagebox.showinfo("AlgoSec evidence", "Connect on AlgoSec Live first.")
            return
        try:
            idx_ = _get_index()
        except Exception:
            idx_ = None
        scope_ = _an_scope_fws(idx_) if idx_ is not None and idx_.rules else [d_["display"] for d_ in as_state["devices"]]
        devs_ = [d_ for d_ in as_state["devices"] if d_["display"] in set(scope_)]
        if not devs_:
            messagebox.showinfo("AlgoSec evidence", "None of the firewalls in scope are visible on AlgoSec.")
            return
        if not messagebox.askyesno("Fetch AlgoSec evidence", "Fetch AlgoSec optimization & risk data for %d firewall(s)?\n"
                                   "About 12 read-only API calls per firewall." % len(devs_)):
            return
        m_, T_ = _as_module(), _tight_module()
        s_ = _as_settings()

        def work(prog):
            raw_, fnd_ = collections.OrderedDict(), []
            for i_, d_ in enumerate(devs_):
                prog(i_, len(devs_), "AlgoSec evidence for %s" % d_["display"])
                data_ = m_.fetch_optimization(cl_, s_, d_, progress=_as_log)
                f_, _sm = T_.optimization_findings(data_, s_)
                raw_[d_["display"]] = data_
                fnd_.extend(f_)
            T_.save_run_snapshot(os.path.join(_as_data_root(), "optimization", "runs"), "optimization", raw_, fnd_, _ov_user())
            prog(len(devs_), len(devs_), "Done")
            return len(devs_)

        def done(n_):
            toast("AlgoSec evidence stored", "%d firewall(s). Running the analysis again…" % n_, "ok")
            _an_run()
        _pg_run("adv", work, done, "Fetching AlgoSec evidence…", lambda i, n, t: an_prog_v.set(("%s (%d/%d)" % (t, i, n)) if n else t))

    an_run.configure(command=_an_run)
    an_fetch.configure(command=_an_fetch)
    an_exp.configure(command=_an_export)
    _init_hsash(an_pw, 0.23)
    _init_sash(an_vpw, 0.58)

    def _an_conn_changed():
        an_banner()

    as_state["listeners"].append(_an_conn_changed)

    # =========================================================================
    # PHASE 3: TRAFFIC FLOW ANALYZER / RFC INTELLIGENCE / CROSS-FIREWALL INTEL
    # Engine: fwaudit_ops.py (no network). Traffic results come only from AlgoSec.
    # =========================================================================
    op_state = {"mod": None}

    def _ops_module():
        if op_state["mod"] is None:
            import importlib.util as _ilu
            pth = os.path.join(tool_dir(), "fwaudit_ops.py")
            if not os.path.isfile(pth):
                raise AuditError("fwaudit_ops.py was not found next to the tool (%s)." % tool_dir())
            spec_ = _ilu.spec_from_file_location("fwaudit_ops", pth)
            mod_ = _ilu.module_from_spec(spec_)
            spec_.loader.exec_module(mod_)
            core_ = sys.modules.get(__name__)
            if core_ is None or not hasattr(core_, "run_audit"):
                import types as _types
                core_ = _types.SimpleNamespace(**globals())
            _register_module(mod_, core_)
            op_state["mod"] = mod_
        return op_state["mod"]

    def _choose_fws(title_, names_, initial_, on_ok):
        dlg_ = tk.Toplevel(root)
        dlg_.title(title_)
        dlg_.transient(root)
        dlg_.geometry("%dx%d" % (_px(420), _px(440)))
        v_f = tk.StringVar()
        ttk.Entry(dlg_, textvariable=v_f).pack(fill="x", padx=10, pady=(10, 4))
        tv_ = ttk.Treeview(dlg_, columns=("Firewall",), show="headings", selectmode="extended")
        tv_.heading("Firewall", text="Firewall")
        tv_.pack(fill="both", expand=True, padx=10)

        def fill(*_):
            q_ = v_f.get().lower()
            tv_.delete(*tv_.get_children())
            for n_ in names_:
                if not q_ or q_ in n_.lower():
                    tv_.insert("", "end", iid=n_, values=(n_,))
                    if n_ in initial_:
                        tv_.selection_add(n_)
        v_f.trace_add("write", fill)
        fill()
        bb_ = tk.Frame(dlg_)
        bb_.pack(fill="x", padx=10, pady=10)
        ttk.Button(bb_, text="Select all", command=lambda: tv_.selection_set(tv_.get_children())).pack(side="left")
        ttk.Button(bb_, text="OK", style="DXC.TButton", command=lambda: (on_ok(list(tv_.selection())), dlg_.destroy())).pack(side="right")

    # ------------------------------------------------ Traffic Flow Analyzer
    p_tf = pages["traffic"]
    tf_state = {"res": None}
    tf_banner = _conn_banner(p_tf)
    tf_form = tk.Frame(p_tf, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"], padx=12, pady=8)
    tf_form.pack(fill="x", pady=(0, 8))
    tfv = dict((k_, tk.StringVar()) for k_ in ("src", "dst", "svc", "proto", "app", "target", "desc", "hist"))
    tfv["proto"].set("TCP")
    tfv["app"].set("any")
    tfv["target"].set("Entire network (all permitted devices)")
    for c_ in (1, 3, 5):
        tf_form.columnconfigure(c_, weight=1)
    for i_, (lab_, k_, hint_) in enumerate((("Source IP(s)", "src", "10.10.10.10"), ("Destination IP(s)", "dst", "172.16.10.10"),
                                            ("Service / port", "svc", "443, https, tcp/8443"))):
        tk.Label(tf_form, text=lab_, bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=0, column=i_ * 2, sticky="w", padx=(0 if i_ == 0 else 10, 4))
        ttk.Entry(tf_form, textvariable=tfv[k_]).grid(row=0, column=i_ * 2 + 1, sticky="ew")
    tk.Label(tf_form, text="Protocol", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=1, column=0, sticky="w", pady=(6, 0))
    ttk.Combobox(tf_form, textvariable=tfv["proto"], values=["TCP", "UDP", "ICMP", "Any"], state="readonly", width=8).grid(row=1, column=1, sticky="w", pady=(6, 0))
    tk.Label(tf_form, text="Firewall / group", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=1, column=2, sticky="w", padx=(10, 4), pady=(6, 0))
    tf_target_cb = ttk.Combobox(tf_form, textvariable=tfv["target"], state="readonly")
    tf_target_cb.grid(row=1, column=3, sticky="ew", pady=(6, 0))
    tk.Label(tf_form, text="Application", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=1, column=4, sticky="w", padx=(10, 4), pady=(6, 0))
    ttk.Entry(tf_form, textvariable=tfv["app"]).grid(row=1, column=5, sticky="ew", pady=(6, 0))
    tk.Label(tf_form, text="Description", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=2, column=0, sticky="w", pady=(6, 0))
    ttk.Entry(tf_form, textvariable=tfv["desc"]).grid(row=2, column=1, columnspan=3, sticky="ew", pady=(6, 0))
    tf_btns = tk.Frame(tf_form, bg=UI["card"])
    tf_btns.grid(row=2, column=4, columnspan=2, sticky="e", pady=(6, 0))
    tf_run = ttk.Button(tf_btns, text="🚦  Run AlgoSec query", style="DXC.TButton")
    tf_run.pack(side="left")
    tf_exp = ttk.Button(tf_btns, text="⬇ Export", state="disabled")
    tf_exp.pack(side="left", padx=4)
    tf_open = ttk.Button(tf_btns, text="Open in AlgoSec", state="disabled")
    tf_open.pack(side="left")
    tf_hist_row = tk.Frame(tf_form, bg=UI["card"])
    tf_hist_row.grid(row=3, column=0, columnspan=6, sticky="ew", pady=(6, 0))
    tk.Label(tf_hist_row, text="Recent queries", bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8, "bold")).pack(side="left")
    tf_hist_cb = ttk.Combobox(tf_hist_row, textvariable=tfv["hist"], state="readonly")
    tf_hist_cb.pack(side="left", fill="x", expand=True, padx=(6, 0))
    tf_prog_v = tk.StringVar(value="")
    tk.Label(tf_hist_row, textvariable=tf_prog_v, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8)).pack(side="right", padx=6)

    tf_verdict = tk.Label(p_tf, text="Results come straight from AlgoSec's Traffic Simulation Query — PolicyPulse does not simulate traffic.",
                          bg=UI["na_soft"], fg=UI["text"], font=("Segoe UI", 12, "bold"), anchor="w", padx=14, pady=8)
    tf_verdict.pack(fill="x", pady=(0, 8))
    tf_vpw = ttk.PanedWindow(p_tf, orient="vertical")
    tf_vpw.pack(fill="both", expand=True)
    tf_top = tk.Frame(tf_vpw, bg=UI["bg"])
    tf_vpw.add(tf_top, weight=2)
    tf_pcard, tf_pin = make_card(tf_top, "Path (AlgoSec)")
    tf_pcard.pack(side="left", fill="both", expand=True, padx=(0, 6))
    tf_canvas = tk.Canvas(tf_pin, bg=UI["card"], highlightthickness=0, height=_px(140))
    tf_canvas.pack(fill="both", expand=True)
    tf_ecard, tf_ein = make_card(tf_top, "Why")
    tf_ecard.pack(side="left", fill="both", expand=True)
    tf_expl = tk.Text(tf_ein, wrap="word", bg=UI["card"], fg=UI["text"], relief="flat", font=("Segoe UI", 9), height=7)
    tf_expl.pack(fill="both", expand=True)
    tf_rcard, tf_rin = make_card(tf_vpw, "Devices & matching rules (AlgoSec)")
    tf_vpw.add(tf_rcard, weight=2)
    TF_COLS = ("Device", "Result", "Rule ID", "Rule Name", "Action", "Source Zone", "Destination Zone", "Source", "Destination", "Service")
    tf_tree = _tree_table(tf_rin, TF_COLS, (130, 70, 90, 150, 60, 90, 100, 170, 170, 130))
    tf_tree.configure(show="headings")
    tf_tree.tag_configure("ok", background=UI["ok_soft"])
    tf_tree.tag_configure("bad", background=UI["bad_soft"])

    def _tf_hist_path():
        return os.path.join(tool_dir(), "fwaudit_traffic_history.json")

    def _tf_hist_load():
        try:
            with open(_tf_hist_path(), "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return []

    def _tf_hist_refresh():
        h_ = _tf_hist_load()
        tf_state["hist"] = h_
        tf_hist_cb.configure(values=["%s  •  %s → %s  %s  •  %s" % (x["at"], ",".join(x["inputs"]["source"]), ",".join(x["inputs"]["destination"]),
                                                                    ",".join(x["inputs"]["service"]), x["verdict"]) for x in h_])

    def _tf_hist_pick(_e=None):
        i_ = tf_hist_cb.current()
        if i_ >= 0:
            x_ = tf_state["hist"][i_]["inputs"]
            tfv["src"].set(",".join(x_["source"]))
            tfv["dst"].set(",".join(x_["destination"]))
            tfv["svc"].set(",".join(x_["service"]))
            tfv["proto"].set("Any")
            tfv["desc"].set(x_.get("description", ""))

    tf_hist_cb.bind("<<ComboboxSelected>>", _tf_hist_pick)

    def _tf_services():
        proto_ = tfv["proto"].get().lower()
        out_ = []
        for t_ in [x for x in re.split(r"[,\s;]+", tfv["svc"].get()) if x]:
            if re.fullmatch(r"\d{1,5}(-\d{1,5})?", t_):
                for p_ in (("tcp", "udp") if proto_ == "any" else (proto_,)):
                    out_.append("icmp" if p_ == "icmp" else "%s/%s" % (p_, t_))
            else:
                out_.append(t_)
        if not out_ and proto_ == "icmp":
            out_.append("icmp")
        return out_

    def _tf_targets():
        vals_ = ["Entire network (all permitted devices)"] + sorted("%s  [%s]" % (d_["display"], d_["tree"]) for d_ in as_state["devices"])
        tf_target_cb.configure(values=vals_)

    def _tf_draw(t_):
        cv_ = tf_canvas
        cv_.delete("all")
        w_, h_ = max(cv_.winfo_width(), 400), max(cv_.winfo_height(), 120)
        devs_ = t_["devices"]
        nat_ = dict((n_["device"], n_) for n_ in t_["nat"])
        nodes_ = [("Source", ", ".join(t_["inputs"].get("source") or [])[:28], None)] + \
                 [(d_["display"], "Allowed" if d_["allowed"] else ("Blocked" if d_["allowed"] is False else "No result"), d_) for d_ in devs_] + \
                 [("Destination", ", ".join(t_["inputs"].get("destination") or [])[:28], None)]
        n_ = len(nodes_)
        bw_ = min(_px(150), (w_ - _px(20)) / n_ - _px(16))
        gap_ = (w_ - n_ * bw_) / (n_ + 1)
        y0_ = max(_px(8), h_ / 2 - _px(40))
        xs_ = []
        for i_, (ttl_, sub_, d_) in enumerate(nodes_):
            x_ = gap_ + i_ * (bw_ + gap_)
            xs_.append(x_)
            if d_ is None:
                fill_, ol_ = UI["primary_soft"], UI["primary"]
            else:
                fill_, ol_ = ((UI["ok_soft"], UI["ok"]) if d_["allowed"] else ((UI["bad_soft"], UI["bad"]) if d_["allowed"] is False else (UI["na_soft"], UI["muted"])))
            cv_.create_rectangle(x_, y0_, x_ + bw_, y0_ + _px(52), fill=fill_, outline=ol_, width=2)
            cv_.create_text(x_ + bw_ / 2, y0_ + _px(16), text=ttl_[:20], fill=UI["ink"], font=("Segoe UI", 9, "bold"))
            cv_.create_text(x_ + bw_ / 2, y0_ + _px(36), text=sub_, fill=ol_, font=("Segoe UI", 8, "bold"))
            nt_ = nat_.get(ttl_) if d_ is not None else None
            if nt_ and (nt_["source_nat"] or nt_["destination_nat"]):
                cv_.create_text(x_ + bw_ / 2, y0_ + _px(66), text="NAT" + (" → %s" % nt_["destination_nat_ip"] if nt_["destination_nat_ip"] else ""),
                                fill=UI["warn"], font=("Segoe UI", 8, "bold"))
        for i_ in range(n_ - 1):
            cv_.create_line(xs_[i_] + bw_, y0_ + _px(26), xs_[i_ + 1], y0_ + _px(26), arrow="last", fill=UI["faint"], width=2)
        if not devs_:
            cv_.create_text(w_ / 2, h_ - _px(14), text="AlgoSec returned no device on this path", fill=UI["muted"], font=("Segoe UI", 8))

    def _tf_show(t_):
        col_ = {"Allowed": (UI["ok_soft"], UI["ok"]), "Blocked": (UI["bad_soft"], UI["bad"]),
                "Partially allowed": (UI["warn_soft"], UI["warn"])}.get(t_["verdict"], (UI["na_soft"], UI["text"]))
        inp_ = t_["inputs"]
        tf_verdict.configure(text="%s   •   %s → %s : %s   •   AlgoSec, %s%s" % (
            t_["verdict"].upper(), ", ".join(inp_.get("source") or []), ", ".join(inp_.get("destination") or []), ", ".join(inp_.get("service") or []),
            t_["at"], ("   •   route: %s" % t_["routing_message"]) if t_["routing_message"] else ""), bg=col_[0], fg=col_[1])
        tf_expl.configure(state="normal")
        tf_expl.delete("1.0", "end")
        tf_expl.insert("end", "\n".join("• " + x_ for x_ in t_["explanation"]))
        tf_expl.configure(state="disabled")
        tf_tree.delete(*tf_tree.get_children())
        for d_ in t_["devices"]:
            res_ = "Allowed" if d_["allowed"] else ("Blocked" if d_["allowed"] is False else "N/A")
            for r_ in d_["rules"] or [None]:
                vals_ = (d_["display"], res_) + ((r_["rule_id"], r_["rule_name"], r_["action"], r_["src_zone"] or "N/A", r_["dst_zone"] or "N/A",
                                                  r_["source"], r_["destination"], r_["service"]) if r_ else ("-", "(no matching rule - default deny)", "", "", "", "", "", ""))
                tf_tree.insert("", "end", values=vals_, tags=("ok",) if d_["allowed"] else (("bad",) if d_["allowed"] is False else ()))
        root.after(50, lambda: _tf_draw(t_))

    def _tf_run_q():
        cl_ = as_state.get("client")
        if cl_ is None:
            messagebox.showinfo("Traffic Flow Analyzer", "Connect on AlgoSec Live first — the query runs on AlgoSec.")
            return
        svc_ = _tf_services()
        if not tfv["src"].get().strip() or not tfv["dst"].get().strip() or not svc_:
            messagebox.showwarning("Traffic Flow Analyzer", "Enter source, destination and service/port.")
            return
        tg_ = tfv["target"].get()
        m_t = re.search(r"\[([^\]]+)\]\s*$", tg_)
        target_ = m_t.group(1) if m_t else ""
        m_, O_ = _as_module(), _ops_module()

        def work(prog):
            prog(0, 1, "Querying AlgoSec")
            r_ = m_.traffic_query(cl_, _as_settings(), tfv["src"].get(), tfv["dst"].get(), svc_, target=target_,
                                  application=tfv["app"].get() or "any", description=tfv["desc"].get().strip(), progress=_as_log)
            prog(1, 1, "Done")
            return O_.normalize_traffic(r_)

        def done(t_):
            tf_state["res"] = t_
            _tf_show(t_)
            tf_exp.configure(state="normal")
            tf_open.configure(state="normal" if t_["ui_url"] else "disabled")
            h_ = _tf_hist_load()
            h_.insert(0, {"at": t_["at"], "inputs": t_["inputs"], "verdict": t_["verdict"]})
            try:
                with open(_tf_hist_path(), "w", encoding="utf-8") as f:
                    json.dump(h_[:30], f, indent=1)
            except OSError:
                pass
            _tf_hist_refresh()
            record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "TRAFFIC_QUERY", "SUCCESS",
                                "%s -> %s %s: %s" % (",".join(t_["inputs"]["source"]), ",".join(t_["inputs"]["destination"]), ",".join(t_["inputs"]["service"]), t_["verdict"]))
        _pg_run("traffic", work, done, "Running AlgoSec traffic query…", lambda i, n, t: tf_prog_v.set(t))

    def _tf_export():
        t_ = tf_state.get("res")
        if not t_:
            return
        p_ = _save_path("PolicyPulse_Traffic_Query_%s.xlsx" % _stamp())
        if p_:
            _ops_module().export_traffic(t_, p_, _ov_user())
            toast("Traffic query exported", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))

    def _tf_open_algosec():
        t_ = tf_state.get("res")
        cl_ = as_state.get("client")
        if t_ and t_["ui_url"] and cl_ is not None:
            u_ = t_["ui_url"] if t_["ui_url"].startswith("http") else cl_.base + "/" + t_["ui_url"].lstrip("/")
            _open_path(u_)

    tf_run.configure(command=_tf_run_q)
    tf_exp.configure(command=_tf_export)
    tf_open.configure(command=_tf_open_algosec)
    _tf_hist_refresh()
    _tf_targets()
    tf_canvas.bind("<Configure>", lambda _e: tf_state.get("res") and _tf_draw(tf_state["res"]))
    as_state["listeners"].append(lambda: (tf_banner(), _tf_targets()))

    # ------------------------------------------------ RFC Intelligence
    p_ri = pages["rfcintel"]
    ri_state = {"res": None, "scope": [], "uploads": [], "sources": {}}
    ri_src = tk.Frame(p_ri, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"], padx=12, pady=8)
    ri_src.pack(fill="x", pady=(0, 8))
    ri_src.columnconfigure(1, weight=1)
    riv = {"rfc": tk.StringVar(value=var["rfc"].get()), "ev": tk.StringVar(value="snapshots"), "filter": tk.StringVar(),
           "audit": tk.BooleanVar(value=True)}
    tk.Label(ri_src, text="1  RFC port sheets folder", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=0, column=0, sticky="w")
    ttk.Entry(ri_src, textvariable=riv["rfc"]).grid(row=0, column=1, sticky="ew", padx=6)
    ttk.Button(ri_src, text="Browse", command=lambda: riv["rfc"].set(filedialog.askdirectory(initialdir=riv["rfc"].get() or tool_dir()) or riv["rfc"].get())).grid(row=0, column=2)
    tk.Label(ri_src, text="2  Current policy evidence", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=1, column=0, sticky="w", pady=(6, 0))
    ri_evf = tk.Frame(ri_src, bg=UI["card"])
    ri_evf.grid(row=1, column=1, columnspan=2, sticky="w", pady=(6, 0))
    ttk.Radiobutton(ri_evf, text="Stored AlgoSec snapshots (Daily review)", value="snapshots", variable=riv["ev"]).pack(side="left")
    ttk.Radiobutton(ri_evf, text="Uploaded rulebase export(s)", value="upload", variable=riv["ev"]).pack(side="left", padx=(12, 4))
    ri_up_lbl = tk.StringVar(value="none")
    ttk.Button(ri_evf, text="Choose files…", command=lambda: _ri_choose_uploads()).pack(side="left")
    tk.Label(ri_evf, textvariable=ri_up_lbl, bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 8)).pack(side="left", padx=6)
    tk.Label(ri_src, text="3  Change-report evidence", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=2, column=0, sticky="w", pady=(6, 0))
    ri_auf = tk.Frame(ri_src, bg=UI["card"])
    ri_auf.grid(row=2, column=1, columnspan=2, sticky="w", pady=(6, 0))
    ttk.Checkbutton(ri_auf, text="Include the latest PolicyPulse audit (Run Audit on the change reports)", variable=riv["audit"]).pack(side="left")
    ri_au_lbl = tk.StringVar(value="")
    tk.Label(ri_auf, textvariable=ri_au_lbl, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8)).pack(side="left", padx=8)
    tk.Label(ri_src, text="4  Scope", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=3, column=0, sticky="w", pady=(6, 0))
    ri_scf = tk.Frame(ri_src, bg=UI["card"])
    ri_scf.grid(row=3, column=1, columnspan=2, sticky="ew", pady=(6, 0))
    ri_sc_lbl = tk.StringVar(value="All firewalls in the evidence")
    ttk.Button(ri_scf, text="Expected firewalls…", command=lambda: _ri_choose_scope()).pack(side="left")
    tk.Label(ri_scf, textvariable=ri_sc_lbl, bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=6)
    tk.Label(ri_scf, text="RFCs (optional)", bg=UI["card"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=(16, 4))
    ttk.Entry(ri_scf, textvariable=riv["filter"], width=28).pack(side="left")
    ri_run = ttk.Button(ri_scf, text="▶  Verify RFCs", style="DXC.TButton")
    ri_run.pack(side="right")
    ri_exp = ttk.Button(ri_scf, text="⬇ PIR report", state="disabled")
    ri_exp.pack(side="right", padx=4)
    ri_prog_v = tk.StringVar(value="")
    tk.Label(ri_src, textvariable=ri_prog_v, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8)).grid(row=4, column=0, columnspan=3, sticky="w")
    ri_kpi = _kpi_strip(p_ri, [("rfcs", "RFCS CHECKED", UI["primary"]), ("ok", "IMPLEMENTED & VERIFIED", UI["ok"]),
                               ("part", "PARTIAL / MISMATCH", UI["warn"]), ("none", "NOT IMPLEMENTED", UI["bad"]),
                               ("man", "MANUAL VERIFICATION", UI["muted"]), ("dcdr", "DC / DR DIFFERENCES", "#7C3AED")])
    ri_nb = ttk.Notebook(p_ri)
    ri_nb.pack(fill="both", expand=True)
    ri_tabs = {}
    for key_, ttl_, cols_, wd_ in (
            ("rfcs", "RFC-wise", ("RFC", "Status", "Lines", "Verified Lines", "Partial / Mismatch", "Not Implemented", "Manual Verification",
                                  "Firewalls With RFC Rules", "Outside Scope", "DC/DR Differences", "Change-Report Audit (PolicyPulse)", "RFC Date"),
             (110, 190, 50, 80, 100, 90, 100, 200, 120, 90, 220, 90)),
            ("lines", "Line verification", ("RFC", "Sr", "Requested", "Firewall", "Status", "Evidence", "Implementing Rules", "Extra / Mismatch", "Confidence"),
             (110, 40, 260, 140, 170, 380, 200, 260, 80)),
            ("firewalls", "Firewall-wise", ("Firewall", "RFC Lines Checked", "Implemented and verified", "Partially implemented", "Mismatches",
                                            "Duplicate implementation", "Requires manual verification", "Not implemented", "RFCs"),
             (160, 100, 130, 120, 90, 130, 150, 110, 300)),
            ("dcdr", "DC / DR differences", ("RFC", "Sr", "Requested", "DC Firewall", "DC Status", "DR Firewall", "DR Status", "Finding"),
             (110, 40, 260, 140, 170, 140, 170, 220)),
            ("no_evidence", "No implementation evidence", ("RFC", "Status", "Lines", "Change-Report Audit (PolicyPulse)", "RFC Sheet"),
             (120, 190, 60, 240, 300))):
        fr_ = tk.Frame(ri_nb, bg=UI["card"], padx=6, pady=6)
        ri_nb.add(fr_, text="  %s  " % ttl_)
        tv_ = _tree_table(fr_, cols_, wd_)
        tv_.configure(show="headings")
        make_sortable(tv_, cols_)
        for st_, bg_ in (("Implemented and verified", UI["ok_soft"]), ("Not implemented", UI["bad_soft"]), ("Firewall mismatch", UI["bad_soft"]),
                         ("Partially implemented", UI["warn_soft"]), ("Source mismatch", UI["warn_soft"]), ("Destination mismatch", UI["warn_soft"]),
                         ("Port mismatch", UI["warn_soft"]), ("Duplicate implementation", "#E8F0FE"), ("Requires manual verification", "#F3F4F6")):
            tv_.tag_configure(st_, background=bg_)
        ri_tabs[key_] = (tv_, cols_)

    def _ri_choose_uploads():
        ps_ = filedialog.askopenfilenames(filetypes=[("Rulebase exports", "*.xlsx *.xlsm *.csv"), ("All files", "*.*")])
        if ps_:
            ri_state["uploads"] = list(ps_)
            riv["ev"].set("upload")
            ri_up_lbl.set("%d file(s): %s" % (len(ps_), ", ".join(os.path.basename(x) for x in ps_[:3])))

    def _ri_names():
        if riv["ev"].get() == "snapshots":
            idx_ = in_state.get("index")
            if idx_ is None:
                try:
                    idx_ = _get_index()
                except Exception:
                    idx_ = None
            return sorted(idx_.firewalls) if idx_ is not None else []
        return []

    def _ri_choose_scope():
        nm_ = _ri_names()
        if not nm_:
            messagebox.showinfo("Scope", "Scope is chosen from the stored AlgoSec snapshots. With uploaded rulebases every uploaded firewall is checked.")
            return

        def ok(sel_):
            ri_state["scope"] = sel_
            ri_sc_lbl.set(("%d expected firewall(s): %s" % (len(sel_), ", ".join(sel_[:4]))) if sel_ else "All firewalls in the evidence")
        _choose_fws("Expected firewalls for these RFCs", nm_, ri_state["scope"], ok)

    def _ri_audit_map():
        ctx_ = last_ctx_holder.get("ctx")
        if not riv["audit"].get() or ctx_ is None or not getattr(ctx_, "rfc_results", None):
            return {}, None
        return (dict((x.number, {"impl": x.impl, "pir": x.pir, "rules": len(x.rules)}) for x in ctx_.rfc_results),
                "PolicyPulse audit of %s (report date %s)" % (", ".join(r_.filename for r_ in ctx_.reports[:3]) or "change reports",
                                                             ctx_.report_date.strftime("%d-%b-%Y")))

    def _ri_refresh_audit_lbl():
        _m, lab_ = _ri_audit_map()
        ri_au_lbl.set(("✓ " + lab_) if lab_ else "no audit in this session yet")

    def _ri_run():
        folder_ = riv["rfc"].get().strip()
        if not folder_ or not os.path.isdir(folder_):
            messagebox.showwarning("RFC Intelligence", "Choose the RFC port sheets folder.")
            return
        if riv["ev"].get() == "upload" and not ri_state["uploads"]:
            messagebox.showwarning("RFC Intelligence", "Choose the rulebase export file(s), or use stored AlgoSec snapshots.")
            return
        O_, I_ = _ops_module(), _intel_module()
        flt_ = set(re.sub(r"\D", "", x) for x in re.split(r"[,\s;]+", riv["filter"].get()) if re.sub(r"\D", "", x))
        audit_, audit_lab = _ri_audit_map()
        ev_mode = riv["ev"].get()
        uploads_ = list(ri_state["uploads"])
        scope_ = list(ri_state["scope"])
        # provenance of each input, decided independently: uploaded file -> IMPORTED; stored snapshots -> the provider's
        # (SIMULATED offline / LIVE at the Bank); change-report audit -> online (provider) or offline Run Audit files (IMPORTED)
        parts_ = [PROV_IMPORTED if ev_mode == "upload" else _mode_provenance()]
        if audit_:
            ctx_now = last_ctx_holder.get("ctx")
            parts_.append(_mode_provenance() if (ctx_now is not None and ctx_now is last_ctx_holder.get("online_ctx")) else PROV_IMPORTED)
        prov_label = _prov_label(parts_)

        def work(prog):
            prog(0, 3, "Reading RFC sheets")
            cfg_ = load_config()
            sheets_, problems_ = load_rfc_folder(folder_, cfg_["rfc"]["filename_regex"], cfg_["rfc"])
            if not sheets_:
                raise AuditError("No RFC port sheets could be read from %s." % folder_)
            prog(1, 3, "Loading policy evidence")
            if ev_mode == "upload":
                idx_ = I_.RuleIndex()
                for p_ in uploads_:
                    idx_.add_rulebase_file(p_, cfg_)
                pol_ = "uploaded rulebase(s): %s" % ", ".join(os.path.basename(x) for x in uploads_)
            else:
                idx_ = _get_index()
                pol_ = "stored AlgoSec snapshots"
            if not idx_.rules:
                raise AuditError("The policy evidence is empty (no rules). Sync on AlgoSec Live or upload a rulebase export.")
            prog(2, 3, "Verifying %d RFC(s)" % len(sheets_))
            v_ = O_.verify_rfcs(sheets_, idx_, [x for x in scope_ if x in idx_.firewalls] or None, audit_, flt_ or None)
            v_["problems"] = problems_
            prog(3, 3, "Done")
            return v_, {"policy": pol_, "audit": audit_lab, "provenance": prov_label}

        def done(r_):
            v_, src_ = r_
            ri_state["res"], ri_state["sources"] = v_, src_
            for key_, (tv_, cols_) in ri_tabs.items():
                tv_.delete(*tv_.get_children())
                for row_ in v_[key_]:
                    tv_.insert("", "end", values=tuple(row_.get(c_, "") for c_ in cols_), tags=(row_.get("Status", ""),))
            c_ = collections.Counter(x["Status"] for x in v_["rfcs"])
            ri_kpi["rfcs"].set(str(len(v_["rfcs"])))
            ri_kpi["ok"].set(str(c_.get(O_.ST_OK, 0)))
            ri_kpi["part"].set(str(sum(c_.get(k_, 0) for k_ in (O_.ST_PART, O_.ST_SRC, O_.ST_DST, O_.ST_PORT, O_.ST_DUP, O_.ST_FW))))
            ri_kpi["none"].set(str(c_.get(O_.ST_NONE, 0)))
            ri_kpi["man"].set(str(c_.get(O_.ST_MAN, 0)))
            ri_kpi["dcdr"].set(str(len(v_["dcdr"])))
            ri_prog_v.set("Verified %d RFC(s) at %s against %s (%s)%s%s" % (
                len(v_["rfcs"]), v_["at"], src_["policy"], v_["index_freshness"], ("; change reports: " + src_["audit"]) if src_["audit"] else "",
                ("; %d RFC sheet problem(s)" % len(v_["problems"])) if v_.get("problems") else ""))
            ri_exp.configure(state="normal")
            _rv_store()[1].add("rfc_verification", _ov_user(), "", "", {"rfcs": len(v_["rfcs"]), "status": dict(c_), "policy": src_["policy"]})
            record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "RFC_VERIFICATION", "SUCCESS",
                                "; ".join("%s %d" % kv for kv in c_.items())[:280])
            toast("RFC verification complete", "%d RFC(s): %d verified, %d not implemented, %d DC/DR difference(s)." % (
                len(v_["rfcs"]), c_.get(O_.ST_OK, 0), c_.get(O_.ST_NONE, 0), len(v_["dcdr"])), "ok")
        _pg_run("rfcintel", work, done, "Verifying RFCs…", lambda i, n, t: ri_prog_v.set(("%s (%d/%d)" % (t, i, n)) if n else t))

    def _ri_export():
        v_ = ri_state.get("res")
        if not v_:
            return
        O_ = _ops_module()
        src_ = dict(ri_state.get("sources") or {})
        label_ = src_.get("provenance") or _mode_provenance()
        p_ = _save_path("PolicyPulse_RFC_PIR_Report_%s.xlsx" % _stamp(), prefix=_prov_prefix(label_))
        if p_:
            # provenance label for THIS thread only - no shared module state is swapped
            with _provenance(label_):
                O_.export_rfc_report(v_, p_, _ov_user(), src_)
            _rv_store()[1].add("export_rfc_report", _ov_user(), "", "", {"path": p_, "provenance": label_})
            toast("PIR report saved", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))

    def _ri_drill(_e=None):
        tv_ = ri_tabs["rfcs"][0]
        s_ = tv_.selection()
        if not s_:
            return
        rfc_ = tv_.item(s_[0], "values")[0]
        ltv_, lcols_ = ri_tabs["lines"]
        ltv_.delete(*ltv_.get_children())
        for row_ in ri_state["res"]["lines"]:
            if row_["RFC"] == rfc_:
                ltv_.insert("", "end", values=tuple(row_.get(c_, "") for c_ in lcols_), tags=(row_.get("Status", ""),))
        ri_nb.select(1)

    ri_tabs["rfcs"][0].bind("<Double-1>", _ri_drill)
    ri_run.configure(command=_ri_run)
    ri_exp.configure(command=_ri_export)
    _ri_refresh_audit_lbl()
    p_ri.bind("<Map>", lambda _e: (_ri_refresh_audit_lbl(), riv["rfc"].get() or riv["rfc"].set(var["rfc"].get())), add="+")

    # ------------------------------------------------ Cross-Firewall Intel
    p_xf = pages["xfw"]
    xf_state = {"cmp": None, "dcdr": [], "rows": [], "sel": []}
    xf_top = tk.Frame(p_xf, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"], padx=12, pady=8)
    xf_top.pack(fill="x", pady=(0, 8))
    xf_sel_lbl = tk.StringVar(value="No firewalls selected")
    ttk.Button(xf_top, text="Select firewalls…", command=lambda: _xf_choose()).pack(side="left")
    tk.Label(xf_top, textvariable=xf_sel_lbl, bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=6)
    xf_run = ttk.Button(xf_top, text="▶  Compare selected", style="DXC.TButton")
    xf_run.pack(side="left", padx=(12, 4))
    xf_pairs = ttk.Button(xf_top, text="DC ↔ DR (auto-paired)")
    xf_pairs.pack(side="left", padx=4)
    xf_exp = ttk.Button(xf_top, text="⬇ Export", state="disabled")
    xf_exp.pack(side="right")
    xf_prog_v = tk.StringVar(value="Compares normalised policy values (addresses, ports, action, applications) — never rule names.")
    tk.Label(p_xf, textvariable=xf_prog_v, bg=UI["bg"], fg=UI["muted"], font=("Segoe UI", 8), anchor="w").pack(fill="x", pady=(0, 6))
    xf_kpi = _kpi_strip(p_xf, [("same", "SAME POLICY (GROUPS)", UI["primary"]), ("both", "PRESENT ON BOTH", UI["ok"]),
                               ("missing", "MISSING ON ONE SIDE", UI["bad"]), ("ports", "DIFFERENT PORTS", UI["warn"]),
                               ("covered", "COVERED DIFFERENTLY", "#7C3AED"), ("unused", "UNUSED ON BOTH", UI["muted"])])
    xf_rcard, xf_rin = make_card(p_xf, "Comparison")
    xf_rcard.pack(fill="both", expand=True)
    xf_fb = tk.Frame(xf_rin, bg=UI["card"])
    xf_fb.pack(fill="x", pady=(0, 6))
    xfv = {"st": tk.StringVar(value="All findings"), "q": tk.StringVar()}
    xf_st_cb = ttk.Combobox(xf_fb, textvariable=xfv["st"], state="readonly", width=34, values=["All findings"])
    xf_st_cb.pack(side="left")
    tk.Label(xf_fb, text="🔍", bg=UI["card"], fg=UI["muted"]).pack(side="left", padx=(8, 0))
    ttk.Entry(xf_fb, textvariable=xfv["q"]).pack(side="left", fill="x", expand=True, padx=(4, 0))
    XF_COLS = ("Firewall", "Rule Name", "Source", "Destination", "Service", "Hit Count", "Status", "Counterpart", "Confidence")
    xf_tree = _tree_table(xf_rin, XF_COLS, (130, 170, 170, 170, 120, 70, 210, 260, 80))
    xf_tree.configure(show="headings")
    make_sortable(xf_tree, XF_COLS)
    for st_, bg_ in (("Missing", UI["bad_soft"]), ("Different", UI["warn_soft"]), ("Present", UI["ok_soft"]), ("Unused", "#F3F4F6"), ("Covered", "#EDE9FE")):
        xf_tree.tag_configure(st_, background=bg_)
    xf_ev = tk.StringVar(value="")
    tk.Label(xf_rin, textvariable=xf_ev, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 9), anchor="w", justify="left",
             wraplength=_px(1100)).pack(fill="x", pady=(6, 0))

    def _xf_choose():
        try:
            idx_ = _get_index()
        except Exception:
            idx_ = None
        nm_ = sorted(idx_.firewalls) if idx_ is not None else []
        if not nm_:
            messagebox.showinfo("Cross-Firewall", "No stored AlgoSec snapshots yet — run a Daily review sync on AlgoSec Live.")
            return

        def ok(sel_):
            xf_state["sel"] = sel_
            xf_sel_lbl.set(("%d selected: %s" % (len(sel_), ", ".join(sel_[:5]))) if sel_ else "No firewalls selected")
        _choose_fws("Firewalls to compare", nm_, xf_state["sel"], ok)

    def _xf_render(*_):
        st_, q_ = xfv["st"].get(), xfv["q"].get().strip().lower()
        xf_tree.delete(*xf_tree.get_children())
        xf_state["shown"] = []
        for r_ in xf_state["rows"]:
            if st_ not in ("", "All findings") and r_["Status"] != st_:
                continue
            if q_ and q_ not in " ".join(str(v_) for v_ in r_.values()).lower():
                continue
            tg_ = next((k_ for k_ in ("Missing", "Different", "Present", "Unused", "Covered") if r_["Status"].startswith(k_)), "")
            xf_tree.insert("", "end", iid=str(len(xf_state["shown"])), tags=(tg_,), values=tuple(r_[c_] for c_ in XF_COLS))
            xf_state["shown"].append(r_)

    def _xf_detail(_e=None):
        s_ = xf_tree.selection()
        if s_:
            r_ = xf_state["shown"][int(s_[0])]
            xf_ev.set("%s rule %s %s — %s. Evidence: %s. Counterpart: %s. Confidence: %s." % (
                r_["Firewall"], r_["Rule No."], r_["Rule Name"], r_["Status"], r_["Evidence"], r_["Counterpart"] or "none", r_["Confidence"]))

    xf_tree.bind("<<TreeviewSelect>>", _xf_detail)
    for v_ in xfv.values():
        v_.trace_add("write", _xf_render)

    def _xf_show(cmp_, dl_):
        xf_state["cmp"], xf_state["dcdr"] = cmp_, dl_
        rows_ = (cmp_["rows"] if cmp_ else []) + [r_ for d_ in dl_ for r_ in d_["rows"]]
        xf_state["rows"] = rows_
        sts_ = collections.Counter(r_["Status"] for r_ in rows_)
        xf_st_cb.configure(values=["All findings"] + [k_ for k_, _n in sts_.most_common()])
        xfv["st"].set("All findings")
        xf_kpi["same"].set(str(cmp_["groups"]) if cmp_ else "—")
        xf_kpi["both"].set(str(sum(n_ for k_, n_ in sts_.items() if k_ == "Present on both")))
        xf_kpi["missing"].set(str(sum(n_ for k_, n_ in sts_.items() if k_.startswith("Missing"))))
        xf_kpi["ports"].set(str(sts_.get("Different ports for the same flow", 0)))
        xf_kpi["covered"].set(str(sum(n_ for k_, n_ in sts_.items() if k_.startswith("Covered"))))
        xf_kpi["unused"].set(str(sts_.get("Unused on DC and DR", 0)))
        nc_ = (cmp_["not_compared"] if cmp_ else 0) + sum(d_["not_compared"] for d_ in dl_)
        xf_prog_v.set("%d finding(s) at %s.  Rules not compared (objects without IPs / negation / disabled): %d.  Zones are not compared across devices." % (
            len(rows_), datetime.datetime.now().strftime("%H:%M:%S"), nc_))
        _xf_render()
        xf_exp.configure(state="normal")

    def _xf_compare(pairs_mode=False):
        O_ = _ops_module()
        sel_ = list(xf_state["sel"])

        def work(prog):
            idx_ = _get_index()
            if pairs_mode:
                prs_ = O_.pair_firewalls(idx_)
                if sel_:
                    prs_ = [p_ for p_ in prs_ if p_[0] in sel_ or p_[1] in sel_]
                if not prs_:
                    raise AuditError("No DC/DR firewall pairs found (pairs come from tab mappings or groups like DC_Core / DR_Core).")
                out_ = []
                for i_, (dc_, dr_, _b) in enumerate(prs_):
                    prog(i_, len(prs_), "Comparing %s vs %s" % (dc_, dr_))
                    out_.append(O_.dcdr_compare(idx_, dc_, dr_))
                return None, out_
            if len(sel_) < 2:
                raise AuditError("Select two or more firewalls.")
            prog(0, 2, "Comparing %d firewalls" % len(sel_))
            cmp_ = O_.compare_firewalls(idx_, set(sel_))
            dl_ = []
            if len(sel_) == 2:
                prog(1, 2, "Side-by-side")
                dl_.append(O_.dcdr_compare(idx_, sel_[0], sel_[1]))
            return cmp_, dl_

        def done(r_):
            _xf_show(*r_)
            record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "CROSS_FIREWALL", "SUCCESS",
                                "%d finding(s)" % len(xf_state["rows"]))
        _pg_run("xfw", work, done, "Comparing firewall policies…", lambda i, n, t: xf_prog_v.set(("%s (%d/%d)" % (t, i, n)) if n else t))

    def _xf_export():
        p_ = _save_path("PolicyPulse_Cross_Firewall_%s.xlsx" % _stamp())
        if p_:
            _ops_module().export_xfw(xf_state.get("cmp"), xf_state.get("dcdr"), p_, _ov_user())
            toast("Comparison exported", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))

    xf_run.configure(command=lambda: _xf_compare(False))
    xf_pairs.configure(command=lambda: _xf_compare(True))
    xf_exp.configure(command=_xf_export)

    # =========================================================================
    # PHASE 4: AUTOMATION CENTER (engine: fwaudit_auto.py, no network)
    # Scheduler runs inside PolicyPulse; AlgoSec jobs reuse the shared session
    # and only run while connected (the password is never stored).
    # =========================================================================
    au_state = {"mod": None, "eng": None, "after": None, "sel_job": None, "alerts_shown": [], "hist_shown": []}

    def _auto_module():
        if au_state["mod"] is None:
            import importlib.util as _ilu
            pth = os.path.join(tool_dir(), "fwaudit_auto.py")
            if not os.path.isfile(pth):
                raise AuditError("fwaudit_auto.py was not found next to the tool (%s)." % tool_dir())
            spec_ = _ilu.spec_from_file_location("fwaudit_auto", pth)
            mod_ = _ilu.module_from_spec(spec_)
            spec_.loader.exec_module(mod_)
            core_ = sys.modules.get(__name__)
            if core_ is None or not hasattr(core_, "run_audit"):
                import types as _types
                core_ = _types.SimpleNamespace(**globals())
            _register_module(mod_, core_)
            au_state["mod"] = mod_
        return au_state["mod"]

    def _au_engine():
        if au_state["eng"] is None:
            au_state["eng"] = _auto_module().Engine(os.path.join(_as_data_root(), "automation"))
        return au_state["eng"]

    class _AlgoSecAdapter(object):
        """Gives automation jobs the shared, already-logged-in AlgoSec session (read-only calls only)."""

        def __init__(self, settings):
            self.s = settings
            self.devices = list(as_state["devices"])

        def connected(self):
            return as_state.get("client") is not None

        def _devs(self, fws):
            return [d_ for d_ in self.devices if not fws or d_["display"] in fws]

        def sync(self, fws, progress=None):
            cl_ = as_state.get("client")
            devs_ = self._devs(fws)
            if not devs_:
                raise AuditError("None of the selected firewalls is in the AlgoSec inventory.")
            return _as_module().run_daily(cl_, self.s, devices=devs_, base_dir=tool_dir(), progress=progress or _as_log, cfg=load_config())

        def optimize(self, fws, progress=None):
            cl_ = as_state.get("client")
            m_, T_ = _as_module(), _tight_module()
            raw_, fnd_, sms_ = collections.OrderedDict(), [], []
            devs_ = self._devs(fws)
            if not devs_:
                raise AuditError("None of the selected firewalls is in the AlgoSec inventory.")
            for d_ in devs_:
                data_ = m_.fetch_optimization(cl_, self.s, d_, progress=progress or _as_log)
                f_, sm_ = T_.optimization_findings(data_, self.s)
                raw_[d_["display"]] = data_
                fnd_.extend(f_)
                sms_.append(sm_)
            store_, trail_ = _rv_store()
            store_.apply(fnd_)
            snap_ = T_.save_run_snapshot(os.path.join(_as_data_root(), "optimization", "runs"), "optimization", raw_, fnd_, "scheduler")
            for sm_ in sms_:
                trail_.add("analysis_run", "scheduler", sm_["firewall"], "", {"kind": "optimization", "findings": sm_["findings"],
                           "by_category": sm_["by_category"], "not_available": list(sm_["not_available"]), "snapshot": snap_})
            return raw_, fnd_, sms_

    def _au_ctx():
        """Built on the GUI thread (reads Tk variables); used by the worker thread."""
        cfg_ = load_config()
        rfc_dir_ = var["rfc"].get().strip()
        return {"data_root": _as_data_root(), "snap_root": _snap_root(),
                "mods": {"I": _intel_module(), "A": _analysis_module(), "O": _ops_module(), "T": _tight_module()},
                "get_index": lambda: _get_index(), "algosec": _AlgoSecAdapter(_as_settings()),
                "reviews_path": _rv_paths()["reviews"], "rfc_folder": rfc_dir_,
                "load_rfc_folder": lambda f_: load_rfc_folder(f_, cfg_["rfc"]["filename_regex"], cfg_["rfc"]),
                "trail": _rv_store()[1], "inventory": [d_["display"] for d_ in as_state["devices"]],
                "on_snapshots_changed": lambda: as_state.__setitem__("snapshots_changed", True), "progress": _as_log}

    p_au = pages["auto"]
    au_head = tk.Frame(p_au, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"], padx=12, pady=8)
    au_head.pack(fill="x", pady=(0, 8))
    au_sched_v = tk.StringVar(value="")
    au_sched_lbl = tk.Label(au_head, textvariable=au_sched_v, bg=UI["card"], font=("Segoe UI", 9, "bold"), anchor="w", justify="left")
    au_sched_lbl.pack(side="left", fill="x", expand=True)
    au_hist_exp = ttk.Button(au_head, text="⬇ Export history & alerts")
    au_hist_exp.pack(side="right")
    au_due_btn = ttk.Button(au_head, text="Run due jobs now")
    au_due_btn.pack(side="right", padx=4)
    au_pause_btn = ttk.Button(au_head, text="Pause scheduler")
    au_pause_btn.pack(side="right")
    au_kpi = _kpi_strip(p_au, [("jobs", "JOBS ENABLED", UI["primary"]), ("next", "NEXT RUN", "#7C3AED"),
                               ("high", "OPEN HIGH ALERTS", UI["bad"]), ("open", "OPEN ALERTS", UI["warn"]),
                               ("failed", "FAILED RUNS (24 H)", UI["bad"]), ("overdue", "OVERDUE REVIEWS", UI["muted"])])
    au_nb = ttk.Notebook(p_au)
    au_nb.pack(fill="both", expand=True)

    def _au_tab(title_):
        fr_ = tk.Frame(au_nb, bg=UI["card"], padx=8, pady=8)
        au_nb.add(fr_, text="  %s  " % title_)
        return fr_

    # ---- Jobs tab
    au_jobs_fr = _au_tab("Jobs")
    au_jbar = tk.Frame(au_jobs_fr, bg=UI["card"])
    au_jbar.pack(fill="x", pady=(0, 6))
    au_run_now = ttk.Button(au_jbar, text="▶  Run now", style="DXC.TButton")
    au_run_now.pack(side="left")
    au_toggle = ttk.Button(au_jbar, text="Enable / Disable")
    au_toggle.pack(side="left", padx=4)
    au_edit = ttk.Button(au_jbar, text="Edit schedule & firewalls…")
    au_edit.pack(side="left")
    au_retry = ttk.Button(au_jbar, text="Retry failed")
    au_retry.pack(side="left", padx=4)
    au_open_rep = ttk.Button(au_jbar, text="Open last report")
    au_open_rep.pack(side="left")
    tk.Label(au_jbar, text="Read-only analyses — no job changes, deletes or deploys rules, or approves RFCs.", bg=UI["card"], fg=UI["muted"],
             font=("Segoe UI", 8)).pack(side="right")
    AU_JCOLS = ("On", "Job", "Schedule", "Firewalls", "Data", "Last Run", "Last Status", "Last Result", "Next Run")
    au_jtree = _tree_table(au_jobs_fr, AU_JCOLS, (40, 250, 120, 120, 70, 130, 80, 330, 220), height=11)
    au_jtree.configure(show="headings", selectmode="browse")
    for st_, bg_ in (("Failed", UI["bad_soft"]), ("Partial", UI["warn_soft"]), ("Success", UI["ok_soft"]), ("off", "#F3F4F6"), ("No data", "#F3F4F6")):
        au_jtree.tag_configure(st_, background=bg_)
    au_jdesc = tk.StringVar(value="Select a job to see what it does.")
    tk.Label(au_jobs_fr, textvariable=au_jdesc, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 9), anchor="w", justify="left",
             wraplength=_px(1150)).pack(fill="x", pady=(6, 0))

    # ---- Alerts tab
    au_al_fr = _au_tab("Alerts")
    au_abar = tk.Frame(au_al_fr, bg=UI["card"])
    au_abar.pack(fill="x", pady=(0, 6))
    auv = {"ast": tk.StringVar(value="Open"), "asev": tk.StringVar(value="All severities"), "aq": tk.StringVar(),
           "metric": tk.StringVar(), "tfw": tk.StringVar(value="All firewalls")}
    ttk.Combobox(au_abar, textvariable=auv["ast"], values=["Open", "Acknowledged", "Resolved", "All"], state="readonly", width=14).pack(side="left")
    ttk.Combobox(au_abar, textvariable=auv["asev"], values=["All severities", "High", "Medium", "Low", "Info"], state="readonly", width=14).pack(side="left", padx=4)
    tk.Label(au_abar, text="🔍", bg=UI["card"], fg=UI["muted"]).pack(side="left")
    ttk.Entry(au_abar, textvariable=auv["aq"], width=30).pack(side="left", padx=4)
    au_ack = ttk.Button(au_abar, text="✓ Acknowledge…")
    au_ack.pack(side="right")
    AU_ACOLS = ("Severity", "Status", "Job", "Firewall", "Alert", "First Seen", "Last Seen", "Count", "Acknowledged By")
    au_atree = _tree_table(au_al_fr, AU_ACOLS, (70, 100, 110, 140, 440, 130, 130, 50, 110), height=12)
    au_atree.configure(show="headings", selectmode="extended")
    make_sortable(au_atree, AU_ACOLS)
    for st_, bg_ in (("High", UI["bad_soft"]), ("Medium", UI["warn_soft"]), ("Low", "#EFF6FF"), ("Info", "#F8FAFC"), ("closed", "#F3F4F6")):
        au_atree.tag_configure(st_, background=bg_)
    au_adet = tk.StringVar(value="")
    tk.Label(au_al_fr, textvariable=au_adet, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 9), anchor="w", justify="left",
             wraplength=_px(1150)).pack(fill="x", pady=(6, 0))

    # ---- History tab
    au_hi_fr = _au_tab("Run history")
    au_hbar = tk.Frame(au_hi_fr, bg=UI["card"])
    au_hbar.pack(fill="x", pady=(0, 6))
    au_hopen = ttk.Button(au_hbar, text="Open report")
    au_hopen.pack(side="left")
    tk.Label(au_hbar, text="Append-only — every run (scheduled, retry, manual) with its status, evidence and report.", bg=UI["card"],
             fg=UI["muted"], font=("Segoe UI", 8)).pack(side="left", padx=8)
    AU_HCOLS = ("Start", "Job", "Trigger", "By", "Status", "Summary", "Alerts", "Duration")
    au_htree = _tree_table(au_hi_fr, AU_HCOLS, (140, 240, 80, 90, 80, 470, 50, 70), height=12)
    au_htree.configure(show="headings", selectmode="browse")
    for st_, bg_ in (("Failed", UI["bad_soft"]), ("Partial", UI["warn_soft"]), ("Success", UI["ok_soft"]), ("No data", "#F3F4F6")):
        au_htree.tag_configure(st_, background=bg_)
    au_hdet = tk.StringVar(value="")
    tk.Label(au_hi_fr, textvariable=au_hdet, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 9), anchor="w", justify="left",
             wraplength=_px(1150)).pack(fill="x", pady=(6, 0))

    # ---- Trends tab
    au_tr_fr = _au_tab("Trends")
    au_tbar = tk.Frame(au_tr_fr, bg=UI["card"])
    au_tbar.pack(fill="x", pady=(0, 6))
    tk.Label(au_tbar, text="Metric", bg=UI["card"], font=("Segoe UI", 8, "bold")).pack(side="left")
    au_metric_cb = ttk.Combobox(au_tbar, textvariable=auv["metric"], state="readonly", width=40)
    au_metric_cb.pack(side="left", padx=6)
    tk.Label(au_tbar, text="Firewall", bg=UI["card"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=(10, 0))
    au_tfw_cb = ttk.Combobox(au_tbar, textvariable=auv["tfw"], state="readonly", width=28)
    au_tfw_cb.pack(side="left", padx=6)
    au_tnote = tk.StringVar(value="")
    tk.Label(au_tbar, textvariable=au_tnote, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8)).pack(side="left", padx=8)
    au_tcv = tk.Canvas(au_tr_fr, bg=UI["card"], highlightthickness=0)
    au_tcv.pack(fill="both", expand=True)
    AU_SNAP_METRIC = "Rules in stored snapshots (all firewalls)"

    # ---- Review queue tab
    au_rq_fr = _au_tab("Review queue")
    au_rbar = tk.Frame(au_rq_fr, bg=UI["card"])
    au_rbar.pack(fill="x", pady=(0, 6))
    au_rq_ref = ttk.Button(au_rbar, text="↻ Refresh")
    au_rq_ref.pack(side="left")
    au_rq_open = ttk.Button(au_rbar, text="Open review page")
    au_rq_open.pack(side="left", padx=4)
    au_rq_v = tk.StringVar(value="")
    tk.Label(au_rbar, textvariable=au_rq_v, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8)).pack(side="left", padx=8)
    AU_RCOLS = ("Firewall", "Item", "Finding", "Source", "Since", "Age (days)", "Overdue")
    au_rtree = _tree_table(au_rq_fr, AU_RCOLS, (170, 170, 200, 220, 140, 80, 70), height=12)
    au_rtree.configure(show="headings")
    make_sortable(au_rtree, AU_RCOLS)
    au_rtree.tag_configure("Yes", background=UI["bad_soft"])
    au_rtree.tag_configure("Unknown", background="#F3F4F6")

    def _au_paused():
        return bool((_au_engine().store.data.get("settings") or {}).get("paused"))

    def _au_header():
        A_ = _auto_module()
        con_ = as_state.get("client") is not None
        if _au_paused():
            au_sched_v.set("⏸ Scheduler paused — no job runs automatically. Run now still works.")
            au_sched_lbl.configure(fg=UI["warn"])
            au_pause_btn.configure(text="Resume scheduler")
        else:
            au_sched_v.set("● Scheduler running in PolicyPulse — checks every %d s, one job at a time.  AlgoSec jobs: %s;  API protection: "
                           "≥ %d min between AlgoSec jobs, ≤ %d scheduled AlgoSec runs per day." % (
                               A_.LIMITS["tick_seconds"], "connected" if con_ else "waiting for connection (password is never stored)",
                               A_.LIMITS["min_algosec_gap_minutes"], A_.LIMITS["max_algosec_runs_per_day"]))
            au_sched_lbl.configure(fg=UI["ok"] if con_ else UI["text"])
            au_pause_btn.configure(text="Pause scheduler")

    def _au_refresh_jobs():
        A_, E_ = _auto_module(), _au_engine()
        sel_ = au_jtree.selection()
        au_jtree.delete(*au_jtree.get_children())
        now_ = datetime.datetime.now()
        nxt_ = []
        for k_ in E_.store.keys():
            j_ = E_.store.job(k_)
            st_ = j_["state"]
            nr_ = E_.store.next_run(k_, now_)
            if j_["enabled"] and nr_:
                nxt_.append((nr_, j_["title"]))
            nxt_txt = "-" if not j_["enabled"] else (st_.get("waiting") or ("due now" if nr_ and nr_ <= now_ else
                                                                          (nr_.strftime("%a %d-%b %H:%M") if nr_ else "manual only")))
            if st_.get("retry_at") and j_["enabled"]:
                nxt_txt = "retry %s" % st_["retry_at"][5:16]
            au_jtree.insert("", "end", iid=k_, tags=(st_.get("last_status", "") if j_["enabled"] else "off",), values=(
                "✔" if j_["enabled"] else "—", j_["title"], A_.describe_schedule(j_["schedule"]),
                ("%d selected" % len(j_["firewalls"])) if j_["firewalls"] else "All", "AlgoSec" if j_["algosec"] else "Local",
                (st_.get("last_start") or "never")[:16], st_.get("last_status", "-"), st_.get("last_summary", ""), nxt_txt))
        if sel_ and au_jtree.exists(sel_[0]):
            au_jtree.selection_set(sel_[0])
        au_kpi["jobs"].set("%d / %d" % (sum(1 for k_ in E_.store.keys() if E_.store.job(k_)["enabled"]), len(E_.store.keys())))
        au_kpi["next"].set(min(nxt_)[0].strftime("%a %H:%M") if nxt_ else "—")
        al_ = E_.alerts.open_alerts()
        au_kpi["open"].set(str(len(al_)))
        au_kpi["high"].set(str(sum(1 for a_ in al_ if a_["severity"] == "High")))
        day_ = (now_ - datetime.timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
        au_kpi["failed"].set(str(sum(1 for r_ in E_.history.read(limit=500) if r_.get("status") == "Failed" and r_.get("start", "") >= day_)))
        lm_ = (E_.store.job("reminders")["state"].get("last_metrics") or {})
        au_kpi["overdue"].set(str(lm_["overdue"]) if isinstance(lm_.get("overdue"), int) else "—")
        _au_header()

    def _au_job_select(_e=None):
        s_ = au_jtree.selection()
        if not s_:
            return
        j_ = _au_engine().store.job(s_[0])
        st_ = j_["state"]
        au_jdesc.set("%s — %s%s%s%s" % (j_["title"], j_["desc"],
                                        ("  Firewalls: %s." % ", ".join(j_["firewalls"])) if j_["firewalls"] else "  Firewalls: all.",
                                        ("  Options: %s." % ", ".join("%s=%s" % kv for kv in j_["options"].items())) if j_["options"] else "",
                                        ("  Last error: %s" % st_["last_error"]) if st_.get("last_error") else ""))

    def _au_alert_rows():
        st_, sev_, q_ = auv["ast"].get(), auv["asev"].get(), auv["aq"].get().strip().lower()
        out_ = []
        for a_ in reversed(_au_engine().alerts.all()):
            if st_ != "All" and a_["status"] != st_:
                continue
            if sev_ != "All severities" and a_["severity"] != sev_:
                continue
            if q_ and q_ not in (a_["title"] + " " + a_["detail"] + " " + a_["firewall"]).lower():
                continue
            out_.append(a_)
        out_.sort(key=lambda a_: (_auto_module().SEV_RANK.get(a_["severity"], 9), a_["last_seen"][::-1]))
        return out_

    def _au_refresh_alerts(*_):
        au_atree.delete(*au_atree.get_children())
        rows_ = _au_alert_rows()
        au_state["alerts_shown"] = rows_
        for i_, a_ in enumerate(rows_):
            au_atree.insert("", "end", iid=a_["id"] + "#%d" % i_, tags=(a_["severity"] if a_["status"] == "Open" else "closed",), values=(
                a_["severity"], a_["status"], a_["job"], a_["firewall"] or "-", a_["title"], a_["first_seen"][:16], a_["last_seen"][:16],
                a_["count"], a_["ack_by"] or ""))

    def _au_alert_sel(_e=None):
        s_ = au_atree.selection()
        if s_:
            a_ = au_state["alerts_shown"][au_atree.index(s_[0])]
            au_adet.set("%s  —  %s%s" % (a_["title"], a_["detail"], ("   [Note: %s]" % a_["ack_note"]) if a_.get("ack_note") else ""))

    def _au_ack():
        s_ = au_atree.selection()
        if not s_:
            toast("No alert selected", "Select one or more alerts.", "warn")
            return
        from tkinter import simpledialog
        who_ = _ov_user() or simpledialog.askstring("Acknowledge", "Your name (recorded in the audit trail):", parent=root) or ""
        if not who_.strip():
            return
        note_ = simpledialog.askstring("Acknowledge", "Note (optional, e.g. action taken or owner informed):", parent=root) or ""
        ids_ = [au_state["alerts_shown"][au_atree.index(x_)]["id"] for x_ in s_]
        n_ = _au_engine().alerts.acknowledge(ids_, who_, note_)
        _rv_store()[1].add("alert_acknowledged", who_, "", "", {"alerts": ids_, "note": note_})
        toast("Alerts acknowledged", "%d alert(s)." % n_, "ok")
        _au_refresh_all()

    def _au_refresh_hist():
        au_htree.delete(*au_htree.get_children())
        rows_ = _au_engine().history.read(limit=500)
        au_state["hist_shown"] = rows_
        for i_, r_ in enumerate(rows_):
            a_, b_ = _auto_module()._parse(r_.get("start")), _auto_module()._parse(r_.get("end"))
            dur_ = ("%ds" % (b_ - a_).total_seconds()) if a_ and b_ and b_ >= a_ else "-"
            au_htree.insert("", "end", iid=str(i_), tags=(r_.get("status", ""),), values=(
                r_.get("start", "")[:16], r_.get("title", r_.get("job")), r_.get("trigger"), r_.get("by"), r_.get("status"),
                r_.get("summary", ""), r_.get("alerts", 0), dur_))

    def _au_hist_sel(_e=None):
        s_ = au_htree.selection()
        if s_:
            r_ = au_state["hist_shown"][int(s_[0])]
            au_hdet.set("Run %s  •  firewalls: %s  •  report: %s%s" % (
                r_.get("run_id"), ", ".join(r_.get("firewalls") or []) or str(r_.get("firewalls_selected")), r_.get("report") or "none",
                ("  •  ERROR: %s" % r_["error"]) if r_.get("error") else ""))

    def _au_open_report(path_):
        if path_ and os.path.isfile(path_):
            _open_path(path_)
        else:
            toast("No report", "This run did not produce a report file.", "warn")

    def _au_trend_draw(*_):
        A_, E_ = _auto_module(), _au_engine()
        lab_ = auv["metric"].get()
        cv_ = au_tcv
        cv_.delete("all")
        w_, h_ = max(cv_.winfo_width(), 500), max(cv_.winfo_height(), 260)
        if lab_ == AU_SNAP_METRIC:
            try:
                pts_ = [(d_, n_) for d_, n_ in _intel_module().snapshot_trend(_snap_root())]
            except Exception:
                pts_ = []
            src_ = "stored AlgoSec snapshots"
            au_tfw_cb.configure(values=["All firewalls"])
        else:
            hist_ = E_.history.read()
            fws_ = A_.trend_firewalls(hist_, lab_) if lab_ in A_.TREND_METRICS else []
            au_tfw_cb.configure(values=["All firewalls"] + fws_)
            fw_ = auv["tfw"].get()
            pts_ = A_.trend_series(hist_, lab_, None if fw_ in ("", "All firewalls") else fw_) if lab_ in A_.TREND_METRICS else []
            src_ = "automation run history (job: %s)" % A_.JOB_TYPES[A_.TREND_METRICS[lab_][0]]["title"] if lab_ in A_.TREND_METRICS else ""
        au_tnote.set("%d data point(s) from %s. Runs without data are gaps, never zeros." % (len(pts_), src_))
        if not pts_:
            cv_.create_text(w_ / 2, h_ / 2, text="No data yet for this metric.\nEnable and run the matching job — each successful run adds a point.",
                            fill=UI["muted"], font=("Segoe UI", 10), justify="center")
            return
        l_, r_, t_, b_ = _px(60), w_ - _px(30), _px(20), h_ - _px(40)
        vals_ = [v_ for _d, v_ in pts_]
        vmax_ = max(vals_) or 1
        vmax_ = vmax_ * 1.15
        cv_.create_line(l_, b_, r_, b_, fill=UI["border"])
        cv_.create_line(l_, t_, l_, b_, fill=UI["border"])
        for i_ in range(5):
            y_ = b_ - (b_ - t_) * i_ / 4.0
            cv_.create_line(l_, y_, r_, y_, fill="#EEF2F7")
            cv_.create_text(l_ - 6, y_, text=("%d" % round(vmax_ * i_ / 4.0)), anchor="e", fill=UI["muted"], font=("Segoe UI", 8))
        n_ = len(pts_)
        xy_ = []
        for i_, (d_, v_) in enumerate(pts_):
            x_ = l_ + (r_ - l_) * (i_ / float(n_ - 1) if n_ > 1 else 0.5)
            y_ = b_ - (b_ - t_) * v_ / vmax_
            xy_.append((x_, y_))
        if n_ > 1:
            cv_.create_line(*[c_ for p_ in xy_ for c_ in p_], fill=UI["primary"], width=2, smooth=False)
        step_ = max(1, n_ // 8)
        for i_, ((x_, y_), (d_, v_)) in enumerate(zip(xy_, pts_)):
            cv_.create_oval(x_ - 4, y_ - 4, x_ + 4, y_ + 4, fill=UI["primary"], outline="white")
            if i_ % step_ == 0 or i_ == n_ - 1:
                cv_.create_text(x_, b_ + _px(14), text=str(d_)[5:16], fill=UI["muted"], font=("Segoe UI", 8))
            if i_ == n_ - 1 or n_ <= 12:
                cv_.create_text(x_, y_ - _px(12), text=str(v_), fill=UI["ink"], font=("Segoe UI", 8, "bold"))

    def _au_refresh_queue():
        def work(prog):
            ctx_ = au_state["ctx_q"]
            j_ = _au_engine().store.job("reminders")
            return _auto_module().review_queue(ctx_, None, float(j_["options"].get("sla_days") or 7)), float(j_["options"].get("sla_days") or 7)

        def done(r_):
            rows_, sla_ = r_
            au_rtree.delete(*au_rtree.get_children())
            for x_ in rows_:
                au_rtree.insert("", "end", tags=(x_["Overdue"],), values=tuple("N/A" if x_[c_] is None else x_[c_] for c_ in AU_RCOLS))
            au_rq_v.set("%d item(s) awaiting review, %d overdue (SLA %g days). Decisions are made on the review pages." % (
                len(rows_), sum(1 for x_ in rows_ if x_["Overdue"] == "Yes"), sla_))
        if pg_state["busy"] or as_state.get("busy"):
            return
        try:
            au_state["ctx_q"] = _au_ctx()
        except AuditError as e_:
            messagebox.showerror("Review queue", str(e_))
            return
        _pg_run("auto", work, done, "Loading review queue…")

    def _au_queue_open():
        s_ = au_rtree.selection()
        src_ = au_rtree.item(s_[0], "values")[3] if s_ else ""
        select_page("tight" if "tightening" in src_.lower() else "aopt")

    def _au_refresh_all(*_):
        try:
            _au_refresh_jobs()
            _au_refresh_alerts()
            _au_refresh_hist()
            _au_trend_draw()
        except AuditError as e_:
            au_sched_v.set(str(e_))

    # ---- running jobs
    def _au_start(key_, trigger_, by_=""):
        if pg_state["busy"] or as_state.get("busy"):
            return False
        E_ = _au_engine()
        try:
            ctx_ = _au_ctx()
        except AuditError as e_:
            if trigger_ == "manual":
                messagebox.showerror("Automation", str(e_))
            logging.getLogger("fwaudit").error("automation job %s not started: %s", key_, e_)
            return False
        title_ = E_.store.job(key_)["title"]

        def work(prog):
            prog(0, 1, "Running %s" % title_)
            return E_.run(key_, ctx_, trigger=trigger_, by=by_)

        def done(rec_):
            _au_refresh_all()
            if rec_ is None:
                if trigger_ == "manual":
                    toast("Waiting for AlgoSec", "%s needs an AlgoSec connection — connect on AlgoSec Live." % title_, "warn")
                return
            record_system_event(by_ or "Scheduler", get_user_role(by_ or ""), "Feature", "AUTOMATION_" + key_.upper(),
                                "FAILED" if rec_["status"] == "Failed" else "SUCCESS", rec_["summary"][:280])
            high_ = [a_ for a_ in E_.alerts.open_alerts() if a_["last_run"] == rec_["run_id"] and a_["severity"] == "High"
                     and a_["first_run"] == rec_["run_id"]]
            kind_ = "bad" if rec_["status"] == "Failed" or high_ else ("warn" if rec_["status"] in ("Partial", "No data") or rec_.get("new_alerts") else "ok")
            toast("Automation: %s — %s" % (title_, rec_["status"]), rec_["summary"][:160] + (
                ("  •  %d new alert(s)" % rec_["new_alerts"]) if rec_.get("new_alerts") else ""), kind_,
                action=("Open", lambda: (select_page("auto"), au_nb.select(1 if rec_.get("new_alerts") else 0))))
        return _pg_run("auto", work, done, "Automation: %s…" % title_, lambda i, n, t: set_busy("Automation: %s" % t) if n else None)

    def _au_tick():
        au_state["after"] = root.after(_auto_module().LIMITS["tick_seconds"] * 1000, _au_tick)
        try:
            E_ = _au_engine()
            if _au_paused() or pg_state["busy"] or as_state.get("busy"):
                return
            plan_ = E_.plan(datetime.datetime.now(), as_state.get("client") is not None)
            E_.note_plan(plan_)
            for k_, act_, _why in plan_:
                if act_ == "run":
                    trig_ = "retry" if E_.store.job(k_)["state"].get("retry_at") else "scheduled"
                    _au_start(k_, trig_)
                    break
            if plan_ and str(pages_current.get("key")) == "auto":
                _au_refresh_jobs()
        except Exception:
            logging.getLogger("fwaudit").error("automation tick failed:\n%s", traceback.format_exc())

    def _au_sel_key():
        s_ = au_jtree.selection()
        if not s_:
            toast("No job selected", "Select a job in the list.", "warn")
            return None
        return s_[0]

    def _au_run_now():
        k_ = _au_sel_key()
        if not k_:
            return
        j_ = _au_engine().store.job(k_)
        if j_["algosec"] and as_state.get("client") is None:
            messagebox.showinfo("Automation", "'%s' uses the AlgoSec API — connect on AlgoSec Live first." % j_["title"])
            return
        if not _au_start(k_, "manual", _ov_user() or "operator"):
            toast("Please wait", "Another task is still running.", "warn")

    def _au_toggle():
        k_ = _au_sel_key()
        if not k_:
            return
        E_ = _au_engine()
        j_ = E_.store.job(k_)
        E_.store.configure(k_, enabled=not j_["enabled"])
        _rv_store()[1].add("automation_job_%s" % ("disabled" if j_["enabled"] else "enabled"), _ov_user() or "operator", "", "",
                           {"job": k_, "schedule": j_["schedule"], "firewalls": j_["firewalls"]})
        _au_refresh_jobs()

    def _au_retry():
        k_ = _au_sel_key()
        if not k_:
            return
        E_ = _au_engine()
        if E_.store.job(k_)["state"].get("last_status") != "Failed":
            toast("Nothing to retry", "The last run of this job did not fail.", "info")
            return
        if not _au_start(k_, "retry", _ov_user() or "operator"):
            toast("Please wait", "Another task is still running.", "warn")

    def _au_edit():
        k_ = _au_sel_key()
        if not k_:
            return
        A_, E_ = _auto_module(), _au_engine()
        j_ = E_.store.job(k_)
        dlg_ = tk.Toplevel(root)
        dlg_.title("Automation job — %s" % j_["title"])
        dlg_.transient(root)
        dlg_.configure(bg=UI["card"], padx=14, pady=12)
        sc_ = j_["schedule"]
        ev_ = {"en": tk.BooleanVar(value=j_["enabled"]), "kind": tk.StringVar(value=sc_.get("kind", "daily")),
               "time": tk.StringVar(value=sc_.get("time", "07:00")), "wd": tk.StringVar(value=A_.WEEKDAYS[int(sc_.get("weekday", 0)) % 7]),
               "hours": tk.StringVar(value=str(sc_.get("hours", 24)))}
        fw_sel = {"v": list(j_["firewalls"])}
        tk.Label(dlg_, text=j_["title"], bg=UI["card"], font=("Segoe UI", 11, "bold")).grid(row=0, column=0, columnspan=4, sticky="w")
        tk.Label(dlg_, text=j_["desc"], bg=UI["card"], fg=UI["muted"], wraplength=_px(520), justify="left",
                 font=("Segoe UI", 8)).grid(row=1, column=0, columnspan=4, sticky="w", pady=(0, 8))
        ttk.Checkbutton(dlg_, text="Enabled", variable=ev_["en"]).grid(row=2, column=0, sticky="w")
        tk.Label(dlg_, text="Schedule", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=3, column=0, sticky="w", pady=4)
        ttk.Combobox(dlg_, textvariable=ev_["kind"], values=["daily", "weekly", "interval", "manual"], state="readonly", width=10).grid(row=3, column=1, sticky="w")
        tk.Label(dlg_, text="Time (HH:MM)", bg=UI["card"], font=("Segoe UI", 8)).grid(row=4, column=0, sticky="w")
        ttk.Entry(dlg_, textvariable=ev_["time"], width=8).grid(row=4, column=1, sticky="w")
        tk.Label(dlg_, text="Weekday (weekly)", bg=UI["card"], font=("Segoe UI", 8)).grid(row=5, column=0, sticky="w")
        ttk.Combobox(dlg_, textvariable=ev_["wd"], values=list(A_.WEEKDAYS), state="readonly", width=6).grid(row=5, column=1, sticky="w")
        tk.Label(dlg_, text="Every N hours (interval)", bg=UI["card"], font=("Segoe UI", 8)).grid(row=6, column=0, sticky="w")
        ttk.Entry(dlg_, textvariable=ev_["hours"], width=8).grid(row=6, column=1, sticky="w")
        fw_lbl = tk.StringVar()

        def fw_txt():
            fw_lbl.set(("%d selected: %s" % (len(fw_sel["v"]), ", ".join(fw_sel["v"][:4]))) if fw_sel["v"] else "All firewalls")
        fw_txt()
        tk.Label(dlg_, text="Firewalls", bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=7, column=0, sticky="w", pady=(8, 0))

        def pick():
            try:
                idx_names = list(_get_index().firewalls)
            except Exception:
                idx_names = []
            names_ = sorted(set(idx_names) | set(d_["display"] for d_ in as_state["devices"]))
            if not names_:
                messagebox.showinfo("Firewalls", "No firewalls known yet — connect to AlgoSec or sync snapshots first.", parent=dlg_)
                return
            _choose_fws("Firewalls for %s" % j_["title"], names_, fw_sel["v"], lambda s_: (fw_sel.__setitem__("v", s_), fw_txt()))
        ttk.Button(dlg_, text="Choose…", command=pick).grid(row=7, column=1, sticky="w", pady=(8, 0))
        tk.Label(dlg_, textvariable=fw_lbl, bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 8, "bold")).grid(row=7, column=2, columnspan=2, sticky="w", pady=(8, 0))
        opt_vars = {}
        for i_, (ok_, ov_) in enumerate(j_["options"].items()):
            tk.Label(dlg_, text=ok_.replace("_", " "), bg=UI["card"], font=("Segoe UI", 8)).grid(row=8 + i_, column=0, sticky="w", pady=2)
            opt_vars[ok_] = tk.StringVar(value=str(ov_))
            ttk.Entry(dlg_, textvariable=opt_vars[ok_], width=50).grid(row=8 + i_, column=1, columnspan=3, sticky="w")
        if j_["algosec"]:
            tk.Label(dlg_, text="AlgoSec API job: runs only while connected; ≥ %d min after another AlgoSec job; interval ≥ %d h." % (
                A_.LIMITS["min_algosec_gap_minutes"], A_.LIMITS["min_algosec_interval_hours"]), bg=UI["card"], fg=UI["warn"],
                font=("Segoe UI", 8)).grid(row=20, column=0, columnspan=4, sticky="w", pady=(8, 0))

        def save():
            try:
                sched_ = {"kind": ev_["kind"].get(), "time": ev_["time"].get().strip(), "weekday": A_.WEEKDAYS.index(ev_["wd"].get()),
                          "hours": float(ev_["hours"].get() or 0)}
            except ValueError:
                messagebox.showerror("Schedule", "Hours must be a number.", parent=dlg_)
                return
            opts_ = {}
            for ok_, v_ in opt_vars.items():
                old_ = j_["options"][ok_]
                try:
                    opts_[ok_] = type(old_)(v_.get().strip()) if not isinstance(old_, str) else v_.get().strip()
                except ValueError:
                    messagebox.showerror("Options", "%s must be a number." % ok_, parent=dlg_)
                    return
            try:
                E_.store.configure(k_, enabled=ev_["en"].get(), schedule=sched_, firewalls=fw_sel["v"], options=opts_)
            except ValueError as e_:
                messagebox.showerror("Schedule", str(e_), parent=dlg_)
                return
            _rv_store()[1].add("automation_job_configured", _ov_user() or "operator", "", "",
                               {"job": k_, "enabled": ev_["en"].get(), "schedule": sched_, "firewalls": fw_sel["v"], "options": opts_})
            dlg_.destroy()
            _au_refresh_jobs()
            _au_job_select()
        bb_ = tk.Frame(dlg_, bg=UI["card"])
        bb_.grid(row=21, column=0, columnspan=4, sticky="e", pady=(12, 0))
        ttk.Button(bb_, text="Cancel", command=dlg_.destroy).pack(side="right")
        ttk.Button(bb_, text="Save", style="DXC.TButton", command=save).pack(side="right", padx=6)

    def _au_pause():
        E_ = _au_engine()
        s_ = E_.store.data.setdefault("settings", {})
        s_["paused"] = not s_.get("paused")
        E_.store.save()
        _rv_store()[1].add("automation_scheduler_%s" % ("paused" if s_["paused"] else "resumed"), _ov_user() or "operator", "", "", {})
        _au_header()

    def _au_run_due():
        E_ = _au_engine()
        plan_ = E_.plan(datetime.datetime.now(), as_state.get("client") is not None)
        E_.note_plan(plan_)
        runs_ = [k_ for k_, a_, _w in plan_ if a_ == "run"]
        if not runs_:
            toast("Nothing due", "; ".join("%s: %s" % (E_.store.job(k_)["title"], w_) for k_, a_, w_ in plan_)[:200] or "No job is due.", "info")
            _au_refresh_jobs()
            return
        _au_start(runs_[0], "scheduled")
        if len(runs_) > 1:
            toast("Queued", "%d more due job(s) will run on the next scheduler checks." % (len(runs_) - 1), "info")

    def _au_export_hist():
        p_ = _save_path("PolicyPulse_Automation_History_%s.xlsx" % _stamp())
        if p_:
            _auto_module().export_history(_au_engine(), p_, _ov_user())
            _rv_store()[1].add("export_automation_history", _ov_user() or "operator", "", "", {"path": p_})
            toast("Automation history exported", os.path.basename(p_), "ok", action=("Open", lambda: _open_path(p_)))

    au_jtree.bind("<<TreeviewSelect>>", _au_job_select)
    au_atree.bind("<<TreeviewSelect>>", _au_alert_sel)
    au_htree.bind("<<TreeviewSelect>>", _au_hist_sel)
    au_htree.bind("<Double-1>", lambda _e: au_htree.selection() and _au_open_report(au_state["hist_shown"][int(au_htree.selection()[0])].get("report")))
    au_jtree.bind("<Double-1>", lambda _e: _au_edit())
    for k_ in ("ast", "asev", "aq"):
        auv[k_].trace_add("write", _au_refresh_alerts)
    auv["metric"].trace_add("write", _au_trend_draw)
    auv["tfw"].trace_add("write", _au_trend_draw)
    au_tcv.bind("<Configure>", _au_trend_draw)
    au_run_now.configure(command=_au_run_now)
    au_toggle.configure(command=_au_toggle)
    au_edit.configure(command=_au_edit)
    au_retry.configure(command=_au_retry)
    au_open_rep.configure(command=lambda: _au_sel_key() and _au_open_report(_au_engine().store.job(au_jtree.selection()[0])["state"].get("last_report")))
    au_ack.configure(command=_au_ack)
    au_hopen.configure(command=lambda: au_htree.selection() and _au_open_report(au_state["hist_shown"][int(au_htree.selection()[0])].get("report")))
    au_rq_ref.configure(command=_au_refresh_queue)
    au_rq_open.configure(command=_au_queue_open)
    au_pause_btn.configure(command=_au_pause)
    au_due_btn.configure(command=_au_run_due)
    au_hist_exp.configure(command=_au_export_hist)
    pages_current = {"key": None}
    p_au.bind("<Map>", lambda _e: (pages_current.__setitem__("key", "auto"), _au_refresh_all()), add="+")
    p_au.bind("<Unmap>", lambda _e: pages_current.__setitem__("key", None), add="+")
    try:
        _A0 = _auto_module()
        au_metric_cb.configure(values=[AU_SNAP_METRIC] + list(_A0.TREND_METRICS))
        auv["metric"].set(AU_SNAP_METRIC)
        au_state["after"] = root.after(15000, _au_tick)
        as_state["listeners"].append(lambda: _au_header())
    except AuditError as e_:
        au_sched_v.set("Automation unavailable: %s" % e_)

    # =========================================================================
    # ONLINE RUN AUDIT (AlgoSec) - a separate page. It CALLS the unchanged
    # offline engine (run_audit) on change reports pulled from AlgoSec; the
    # offline Run Audit tab and the PIR policy engine are not modified.
    # =========================================================================
    p_oa = pages["onaudit"]
    oa_state = {"fws": [], "res": None}
    oa_banner = _conn_banner(p_oa)
    oa_form = tk.Frame(p_oa, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"], padx=12, pady=8)
    oa_form.pack(fill="x", pady=(0, 8))
    oa_form.columnconfigure(1, weight=1)
    _oa_today = datetime.date.today()
    oav = {"from": tk.StringVar(value=str(_oa_today - datetime.timedelta(days=1))), "to": tk.StringVar(value=str(_oa_today - datetime.timedelta(days=1))),
           "per_day": tk.BooleanVar(value=True), "src": tk.StringVar(value="algosec"), "rfc": tk.StringVar(value=var["rfc"].get()),
           "smax": tk.StringVar(value=var["smax"].get() if "smax" in var else ""), "op": tk.StringVar(value=_ov_user() or "")}

    def _oa_lbl(r_, t_):
        tk.Label(oa_form, text=t_, bg=UI["card"], font=("Segoe UI", 8, "bold")).grid(row=r_, column=0, sticky="w", pady=3)

    _oa_lbl(0, "1  Firewalls")
    oa_fw_row = tk.Frame(oa_form, bg=UI["card"])
    oa_fw_row.grid(row=0, column=1, columnspan=2, sticky="ew")
    ttk.Button(oa_fw_row, text="Select firewalls…", command=lambda: _oa_pick()).pack(side="left")
    oa_fw_lbl = tk.StringVar(value="No firewalls selected")
    tk.Label(oa_fw_row, textvariable=oa_fw_lbl, bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=6)
    _oa_lbl(1, "2  Change dates")
    oa_dt = tk.Frame(oa_form, bg=UI["card"])
    oa_dt.grid(row=1, column=1, columnspan=2, sticky="w")
    tk.Label(oa_dt, text="From", bg=UI["card"], font=("Segoe UI", 8)).pack(side="left")
    ttk.Entry(oa_dt, textvariable=oav["from"], width=12).pack(side="left", padx=4)
    tk.Label(oa_dt, text="To", bg=UI["card"], font=("Segoe UI", 8)).pack(side="left", padx=(8, 0))
    ttk.Entry(oa_dt, textvariable=oav["to"], width=12).pack(side="left", padx=4)
    for lab_, days_ in (("Yesterday", 1), ("Last 7 days", 7), ("Last 30 days", 30)):
        ttk.Button(oa_dt, text=lab_, command=lambda d_=days_: (oav["from"].set(str(datetime.date.today() - datetime.timedelta(days=d_))),
                                                             oav["to"].set(str(datetime.date.today() - datetime.timedelta(days=1 if d_ == 1 else 0))))).pack(side="left", padx=2)
    ttk.Checkbutton(oa_dt, text="One report per day (like the daily AlgoSec export)", variable=oav["per_day"]).pack(side="left", padx=(12, 0))
    _oa_lbl(2, "3  Change source")
    oa_src = tk.Frame(oa_form, bg=UI["card"])
    oa_src.grid(row=2, column=1, columnspan=2, sticky="w")
    ttk.Radiobutton(oa_src, text="AlgoSec Changes Summary report (official; API user needs the admin flag)", value="algosec",
                    variable=oav["src"]).pack(side="left")
    ttk.Radiobutton(oa_src, text="Compare stored AlgoSec snapshots (any user; days that were synced)", value="snapshots",
                    variable=oav["src"]).pack(side="left", padx=(12, 0))
    for r_, (lab_, k_, kind_) in enumerate((("4  RFC port sheets folder", "rfc", "dir"), ("5  SMAX export (optional)", "smax", "file")), 3):
        _oa_lbl(r_, lab_)
        ttk.Entry(oa_form, textvariable=oav[k_]).grid(row=r_, column=1, sticky="ew", padx=(0, 6))
        ttk.Button(oa_form, text="Browse", command=(lambda k_=k_: oav[k_].set(filedialog.askdirectory(initialdir=oav[k_].get() or tool_dir()) or oav[k_].get()))
                   if kind_ == "dir" else (lambda k_=k_: oav[k_].set(filedialog.askopenfilename(
                       filetypes=[("SMAX export", "*.xlsx *.xlsm *.xls *.csv"), ("All files", "*.*")]) or oav[k_].get()))).grid(row=r_, column=2)
    _oa_lbl(5, "6  Operator (PREPARED BY)")
    oa_last = tk.Frame(oa_form, bg=UI["card"])
    oa_last.grid(row=5, column=1, columnspan=2, sticky="ew")
    ttk.Entry(oa_last, textvariable=oav["op"], width=24).pack(side="left")
    oa_run = ttk.Button(oa_last, text="▶  Run Online Audit", style="DXC.TButton")
    oa_run.pack(side="right")
    oa_load = ttk.Button(oa_last, text="Show in Audit Results", state="disabled")
    oa_load.pack(side="right", padx=4)
    oa_folder_btn = ttk.Button(oa_last, text="📂 Output folder", state="disabled")
    oa_folder_btn.pack(side="right")
    oa_prog = tk.StringVar(value="Same PIR engine and the same reports as the offline Run Audit tab — only the change reports come live from AlgoSec. "
                                 "The offline Run Audit tab is not affected.")
    tk.Label(p_oa, textvariable=oa_prog, bg=UI["bg"], fg=UI["muted"], font=("Segoe UI", 8), anchor="w", justify="left",
             wraplength=_px(1200)).pack(fill="x", pady=(0, 6))
    oa_kpi = _kpi_strip(p_oa, [("rules", "RULES AUDITED", UI["primary"]), ("yes", "PIR = YES", UI["ok"]), ("no", "PIR = NO", UI["bad"]),
                               ("review", "REVIEW", UI["warn"]), ("na", "N/A", UI["muted"]), ("status", "OVERALL STATUS", "#7C3AED")])
    oa_miss = tk.Frame(p_oa, bg=UI["card"], highlightthickness=1, highlightbackground=UI["border"], padx=12, pady=6)
    oa_miss.pack(fill="x", pady=(0, 8))
    oa_miss_v = tk.StringVar(value="Missing RFC Sheets: —")
    oa_miss_l = tk.Frame(oa_miss, bg=UI["card"])
    oa_miss_l.pack(side="left", fill="x", expand=True)
    tk.Label(oa_miss_l, textvariable=oa_miss_v, bg=UI["card"], fg="#B45309", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")
    oa_issue_v = tk.StringVar(value="")
    tk.Label(oa_miss_l, textvariable=oa_issue_v, bg=UI["card"], fg=UI["muted"], font=("Segoe UI", 8), anchor="w").pack(fill="x")
    oa_rerun = ttk.Button(oa_miss, text="↻ Re-run audit (same changes)", state="disabled")
    oa_rerun.pack(side="right")
    oa_fetch = ttk.Button(oa_miss, text="Fetch from SMAX", style="DXC.TButton", state="disabled")
    oa_fetch.pack(side="right", padx=4)
    oa_copy_dl = ttk.Button(oa_miss, text="Copy SMAX Downloader", state="disabled")
    oa_copy_dl.pack(side="right")
    oa_copy_miss = ttk.Button(oa_miss, text="Copy Missing RFCs", state="disabled")
    oa_copy_miss.pack(side="right", padx=4)
    oa_nb = ttk.Notebook(p_oa)
    oa_nb.pack(fill="both", expand=True)
    oa_tabs = {}
    for key_, ttl_, cols_, wd_ in (
            ("fw", "Per firewall", ("Firewall Tab", "Rules", "YES", "NO", "REVIEW", "N/A", "Risky"), (240, 70, 60, 60, 70, 60, 60)),
            ("rfc", "RFC sheets & issues", ("Issue", "RFC", "Firewall Tab", "Rule", "Change", "PIR", "Detail"),
             (190, 120, 150, 210, 80, 70, 520)),
            ("chg", "Changes pulled from AlgoSec", ("Firewall", "From", "To", "Rule Changes", "Method", "Result", "Note"),
             (200, 90, 90, 90, 230, 90, 380)),
            ("out", "Reports", ("Report", "File"), (260, 800)),
            ("warn", "Warnings", ("Severity", "Message"), (80, 1000))):
        fr_ = tk.Frame(oa_nb, bg=UI["card"], padx=6, pady=6)
        oa_nb.add(fr_, text="  %s  " % ttl_)
        tv_ = _tree_table(fr_, cols_, wd_)
        tv_.configure(show="headings")
        oa_tabs[key_] = tv_
    oa_tabs["chg"].tag_configure("FAILED", background=UI["bad_soft"])
    make_sortable(oa_tabs["rfc"], ("Issue", "RFC", "Firewall Tab", "Rule", "Change", "PIR", "Detail"))
    for tg_, bg_ in (("missing", UI["bad_soft"]), ("noid", UI["warn_soft"]), ("desc", "#EFF6FF"), ("bad", UI["bad_soft"]), ("ok", UI["ok_soft"])):
        oa_tabs["rfc"].tag_configure(tg_, background=bg_)
    oa_tabs["out"].bind("<Double-1>", lambda _e: oa_tabs["out"].selection() and _open_path(oa_tabs["out"].item(oa_tabs["out"].selection()[0], "values")[1]))

    def _oa_pick():
        names_ = sorted(d_["display"] for d_ in as_state["devices"])
        if not names_:
            messagebox.showinfo("Online Run Audit", "Connect on AlgoSec Live first — the firewall list comes from AlgoSec.")
            return

        def ok(sel_):
            oa_state["fws"] = sel_
            oa_fw_lbl.set(("%d selected: %s" % (len(sel_), ", ".join(sel_[:5]))) if sel_ else "No firewalls selected")
        _choose_fws("Firewalls to audit", names_, oa_state["fws"], ok)

    def _oa_run():
        cl_ = as_state.get("client")
        if cl_ is None:
            messagebox.showinfo("Online Run Audit", "Connect on AlgoSec Live first. (Offline audits stay on the Run Audit tab.)")
            return
        devs_ = [d_ for d_ in as_state["devices"] if d_["display"] in set(oa_state["fws"])]
        if not devs_:
            messagebox.showwarning("Online Run Audit", "Select the firewall(s) to audit.")
            return
        try:
            d0_ = datetime.datetime.strptime(oav["from"].get().strip(), "%Y-%m-%d").date()
            d1_ = datetime.datetime.strptime(oav["to"].get().strip(), "%Y-%m-%d").date()
        except ValueError:
            messagebox.showwarning("Online Run Audit", "Dates must be YYYY-MM-DD.")
            return
        rfc_ = oav["rfc"].get().strip()
        if not rfc_ or not os.path.isdir(rfc_):
            messagebox.showwarning("Online Run Audit", "Choose the RFC port sheets folder.")
            return
        smax_ = oav["smax"].get().strip()
        if smax_ and not os.path.isfile(smax_):
            messagebox.showwarning("Online Run Audit", "The SMAX export file was not found.")
            return
        m_, s_, src_, per_ = _as_module(), _as_settings(), oav["src"].get(), oav["per_day"].get()
        op_ = oav["op"].get().strip() or None
        out_dir_ = os.path.join(_as_data_root(), "online_audit", "%s_to_%s_%s" % (min(d0_, d1_), max(d0_, d1_), _stamp()))

        def make_work(allow_oor, use_existing):
            def work(prog):
                prog(0, 2, "Pulling changes from AlgoSec for %d firewall(s)" % len(devs_))
                if use_existing is not None:
                    ex_ = use_existing
                else:
                    ex_ = m_.extract_changes(cl_, s_, devs_, d0_, d1_, per_day=per_, source=src_, base_dir=tool_dir(),
                                             progress=lambda t_: (_as_log(t_), prog(0, 2, t_)), allow_out_of_range=allow_oor)
                    if ex_.get("needs_confirmation") and not allow_oor:
                        return ("confirm", ex_)          # never substitute other dates silently - ask the operator
                if not ex_["files"] and ex_.get("no_changes") and not ex_["errors"]:
                    raise AuditError("AlgoSec reports no rule changes for %d firewall/period(s) %s..%s - nothing to audit." % (
                        len(ex_["no_changes"]), ex_["from"], ex_["to"]))
                if not ex_["files"]:
                    raise AuditError("No change reports could be pulled from AlgoSec. %s %s" % (
                        ex_.get("hint") or "", "; ".join("%s %s..%s: %s" % tuple(e_) for e_ in ex_["errors"][:4])))
                prog(1, 2, "Running the PIR audit (same engine as Run Audit)")
                ctx_, outs_ = run_audit([ex_["folder"]], rfc_, out_dir_, load_config(), None,
                                        progress=lambda t_: prog(1, 2, t_), smax_path=smax_ or None, operator=op_)
                outs_ = _sim_rename_outputs(outs_)
                prog(2, 2, "Done")
                return ex_, ctx_, outs_
            return work

        def done_or_confirm(r_):
            if isinstance(r_, tuple) and len(r_) == 2 and r_[0] == "confirm":
                ex_ = r_[1]
                lines_ = ["%s: requested %s..%s, stored snapshots available %s -> %s" % (
                    o_["device"], o_["requested"][0], o_["requested"][1], o_["candidate"][0], o_["candidate"][1]) for o_ in ex_["out_of_range"][:12]]
                if messagebox.askyesno("Snapshots outside the requested period",
                                       "No stored snapshots bound the requested period for %d firewall/period(s):\n\n%s\n\n"
                                       "Compare the available snapshots instead? The reports will be marked OUT-OF-RANGE FALLBACK "
                                       "with the real dates.\n\nNo = audit only the firewalls that have data for the requested period."
                                       % (len(ex_["out_of_range"]), "\n".join(lines_))):
                    record_system_event(_ov_user() or "Operator", get_user_role(_ov_user() or ""), "Feature", "OUT_OF_RANGE_CONFIRMED",
                                        "SUCCESS", "%d firewall/period(s)" % len(ex_["out_of_range"]))
                    _pg_run("onaudit", make_work(True, None), done_or_confirm, "Online Run Audit (confirmed dates)…",
                            lambda i, n, t: oa_prog.set(t))
                elif ex_["files"]:
                    _pg_run("onaudit", make_work(False, ex_), done_or_confirm, "Online Run Audit…", lambda i, n, t: oa_prog.set(t))
                else:
                    oa_prog.set("Not audited: no stored snapshots inside the requested period %s..%s (out-of-range comparison declined)."
                                % (d0_, d1_))
                return
            _oa_done(r_)

        oa_state["last_args"] = {"rfc": rfc_, "smax": smax_, "op": op_, "devs": devs_, "src": src_, "out_root": out_dir_}
        _pg_run("onaudit", make_work(False, None), done_or_confirm, "Online Run Audit…", lambda i, n, t: oa_prog.set(t))

    def _oa_done(r_):
        a_ = oa_state["last_args"]
        rfc_, op_, devs_, src_ = a_["rfc"], a_["op"], a_["devs"], a_["src"]
        if True:
            ex_, ctx_, outs_ = r_
            oa_state["res"] = r_
            st_ = collections.Counter(ctx_.verdicts[x_.uid].status for x_ in ctx_.rules)
            for k_, v_ in (("rules", len(ctx_.rules)), ("yes", st_["YES"]), ("no", st_["NO"]), ("review", st_["REVIEW"]), ("na", st_["N/A"]),
                           ("status", ctx_.status)):
                oa_kpi[k_].set(str(v_))
            for tv_ in oa_tabs.values():
                tv_.delete(*tv_.get_children())
            by_tab_ = collections.OrderedDict((td_.name, []) for td_ in ctx_.tabs)
            for ru_ in ctx_.rules:
                by_tab_.setdefault(ru_.tab, []).append(ru_)
            for name_, rs_ in by_tab_.items():
                if rs_:
                    c_ = collections.Counter(ctx_.verdicts[x_.uid].status for x_ in rs_)
                    oa_tabs["fw"].insert("", "end", values=(name_, len(rs_), c_["YES"], c_["NO"], c_["REVIEW"], c_["N/A"],
                                                            sum(1 for x_ in rs_ if ctx_.verdicts[x_.uid].risky_rule)))
            for f_ in ex_["files"]:
                oa_tabs["chg"].insert("", "end", values=(f_["device"], f_["from"], f_["to"], f_["rule_changes"], f_["method"], "Pulled", f_["note"]))
            for e_ in ex_["errors"]:
                oa_tabs["chg"].insert("", "end", tags=("FAILED",), values=(e_[0], e_[1], e_[2], "", "", "FAILED", e_[3]))
            names_ = ["Daily consolidated report", "Audit workbook", "HTML report"]
            for i_, p_ in enumerate(outs_):
                oa_tabs["out"].insert("", "end", values=(names_[i_] if i_ < len(names_) else os.path.splitext(os.path.basename(p_))[1].upper().strip("."), p_))
            oa_tabs["out"].insert("", "end", values=("Changes pulled from AlgoSec (index)", ex_["index"]))
            for sev_, msg_ in ctx_.warnings:
                oa_tabs["warn"].insert("", "end", values=(sev_, msg_))
            if ex_.get("hint"):
                oa_tabs["warn"].insert("", "end", values=("INFO", ex_["hint"]))
            oa_load.configure(state="normal")
            oa_folder_btn.configure(state="normal")
            oa_prog.set("Audited %d rule(s) from %d change report(s) pulled %s (%s → %s), %d firewall/day(s) failed.  Output: %s" % (
                len(ctx_.rules), len(ex_["files"]), "from AlgoSec" if src_ == "algosec" else "from stored snapshots", ex_["from"], ex_["to"],
                len(ex_["errors"]), os.path.dirname(outs_[0]) if outs_ else a_["out_root"]))
            _oa_fill_rfc(ctx_)
            oa_rerun.configure(state="normal")
            if ex_.get("fallback"):
                oa_prog.set(oa_prog.get() + "\nNOTICE: " + ex_["hint"])
                _as_log("NOTICE: " + ex_["hint"])
            _rv_store()[1].add("online_run_audit", op_ or _ov_user() or "operator", "", "", {
                "firewalls": [d_["display"] for d_ in devs_], "from": ex_["from"], "to": ex_["to"], "source": src_,
                "rules": len(ctx_.rules), "status": ctx_.status, "outputs": outs_, "failed": len(ex_["errors"])})
            record_system_event(op_ or "Operator", get_user_role(op_ or ""), "Feature", "ONLINE_RUN_AUDIT", "SUCCESS",
                                "%d rules | %s | %s..%s" % (len(ctx_.rules), ctx_.status, ex_["from"], ex_["to"]))
            toast("Online audit complete", "%d rule(s): %d YES, %d NO, %d REVIEW — %s" % (
                len(ctx_.rules), st_["YES"], st_["NO"], st_["REVIEW"], ctx_.status), "ok" if ctx_.status == "PASS" else "warn")

    def _oa_fill_rfc(ctx_):
        """RFC identification issues - computed from the audit result (read-only)."""
        tv_ = oa_tabs["rfc"]
        tv_.delete(*tv_.get_children())
        miss_ = sorted(set(n_ for ru_ in ctx_.rules for n_ in ru_.chain if n_ not in ctx_.sheets))
        oa_state["missing"] = miss_
        no_id = desc_only = 0
        for ru_ in ctx_.rules:
            v_ = ctx_.verdicts[ru_.uid]
            base_ = (ru_.tab, ru_.name, ru_.change_type, v_.status)
            if not ru_.chain:
                if ru_.desc_rfcs:
                    desc_only += 1
                    tv_.insert("", "end", tags=("desc",), values=("RFC only in description", ", ".join("RFC" + x_ for x_ in ru_.desc_rfcs)) + base_ + (
                        "The rule name carries no RFC number; the description does. Rename the rule to include the RFC for clean evidence.",))
                else:
                    no_id += 1
                    tv_.insert("", "end", tags=("noid",), values=("RFC not identified", "-") + base_ + (
                        "No RFC number in the rule name or description - the change cannot be matched to an RFC (PIR cannot be YES).",))
                continue
            for n_ in ru_.chain:
                if n_ not in ctx_.sheets:
                    tv_.insert("", "end", tags=("missing",), values=("RFC sheet missing", "RFC" + n_) + base_ + (
                        "No port sheet RFC_%s.xlsx in the RFC folder - fetch it from SMAX, then re-run." % n_,))
        for nm_, why_ in getattr(ctx_, "sheet_problems", None) or []:
            tv_.insert("", "end", tags=("bad",), values=("RFC sheet unreadable", nm_, "-", "-", "-", "-", why_))
        used_ = set(n_ for ru_ in ctx_.rules for n_ in ru_.chain)
        for n_ in sorted(used_ & set(ctx_.sheets)):
            rs_ = [ru_ for ru_ in ctx_.rules if n_ in ru_.chain]
            c_ = collections.Counter(ctx_.verdicts[x_.uid].status for x_ in rs_)
            tv_.insert("", "end", tags=("ok",), values=("RFC sheet present", "RFC" + n_, ", ".join(sorted(set(x_.tab for x_ in rs_))),
                                                        "%d rule(s)" % len(rs_), "", "/".join("%s %d" % kv for kv in sorted(c_.items())),
                                                        "Sheet found and used for verification."))
        oa_miss_v.set("Missing RFC Sheets: %d%s" % (len(miss_), " (All Present)" if not miss_ else ""))
        oa_issue_v.set("Rules without an RFC: %d  •  RFC only in description: %d  •  unreadable sheets: %d" % (
            no_id, desc_only, len(getattr(ctx_, "sheet_problems", None) or [])))
        st_ = "normal" if miss_ else "disabled"
        for b_ in (oa_copy_miss, oa_copy_dl, oa_fetch):
            b_.configure(state=st_)

    def _oa_copy_missing():
        items_ = oa_state.get("missing") or []
        if items_:
            txt_ = "\n".join("RFC" + n_ for n_ in items_)
            root.clipboard_clear()
            root.clipboard_append(txt_)
            messagebox.showinfo("Copied", "Copied %d missing RFC(s) to clipboard:\n%s" % (len(items_), txt_))

    def _oa_copy_dl():
        items_ = oa_state.get("missing") or []
        if not items_:
            return
        s_cfg = load_config().get("smax", {})
        root.clipboard_clear()
        root.clipboard_append(build_smax_browser_script(items_, s_cfg.get("base_url") or CONFIG["smax"]["base_url"],
                                                        s_cfg.get("tenant_id") or CONFIG["smax"]["tenant_id"]))
        messagebox.showinfo("SMAX Downloader Copied", "Copied the SMAX batch downloader for %d missing RFC(s).\n\n"
                            "1. Open your logged-in SMAX tab in Edge/Chrome.\n2. Press F12 -> Console, paste (Ctrl+V), Enter.\n"
                            "3. Move the RFC_*.xlsx files into the RFC folder of this page and click 'Re-run audit'." % len(items_))

    oa_fetch_q = queue.Queue()

    def _oa_fetch():
        items_ = oa_state.get("missing") or []
        if not items_:
            return
        rfc_dir_ = oav["rfc"].get().strip()
        if not rfc_dir_ or not os.path.isdir(rfc_dir_):
            messagebox.showwarning("Fetch from SMAX", "Choose the RFC port sheets folder first.")
            return
        sp_ = os.path.join(tool_dir(), "smax_fetch.py")
        if not os.path.isfile(sp_):
            messagebox.showerror("smax_fetch.py Not Found", "Place smax_fetch.py in the same folder as the tool:\n%s" % tool_dir())
            return

        def launch(u_, p_):
            oa_fetch.configure(state="disabled")
            oa_prog.set("Fetching %d missing RFC(s) from SMAX into %s…" % (len(items_), rfc_dir_))

            def bg():
                import subprocess
                try:
                    proc_ = subprocess.Popen(smax_fetch_command(items_, rfc_dir_, load_config(), u_, sp_), stdin=subprocess.PIPE,
                                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
                    out_, _e = proc_.communicate(input=p_ + "\n", timeout=300)
                    oa_fetch_q.put((proc_.returncode, out_ or ""))
                except Exception as ex_:
                    oa_fetch_q.put((-1, "SMAX fetch error: %s" % ex_))
            threading.Thread(target=bg, daemon=True).start()
            root.after(500, _oa_fetch_poll)

        if smax_session_creds["user"] and smax_session_creds["pw"]:
            launch(smax_session_creds["user"], smax_session_creds["pw"])
            return
        dlg_ = tk.Toplevel(root)
        dlg_.title("SMAX Login — Fetch Missing RFCs")
        dlg_.transient(root)
        dlg_.grab_set()
        frm_ = tk.Frame(dlg_, bg="#FFFFFF", padx=16, pady=14)
        frm_.pack(fill="both", expand=True)
        tk.Label(frm_, text="Download %d missing RFC(s) from SMAX" % len(items_), bg="#FFFFFF", font=("Segoe UI", 10, "bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        vu_, vp_, vr_ = tk.StringVar(value=smax_session_creds["user"]), tk.StringVar(), tk.BooleanVar(value=True)
        tk.Label(frm_, text="SMAX Username:", bg="#FFFFFF").grid(row=1, column=0, sticky="w", pady=3)
        eu_ = ttk.Entry(frm_, textvariable=vu_, width=28)
        eu_.grid(row=1, column=1, padx=(8, 0), pady=3)
        tk.Label(frm_, text="SMAX Password:", bg="#FFFFFF").grid(row=2, column=0, sticky="w", pady=3)
        ep_ = ttk.Entry(frm_, textvariable=vp_, show="*", width=28)
        ep_.grid(row=2, column=1, padx=(8, 0), pady=3)
        ttk.Checkbutton(frm_, text="Keep in memory for this session only", variable=vr_).grid(row=3, column=0, columnspan=2, sticky="w", pady=(6, 8))

        def go(*_):
            u_, p_ = vu_.get().strip(), vp_.get()
            if not u_ or not p_:
                messagebox.showwarning("Missing Credentials", "Enter both SMAX username and password.", parent=dlg_)
                return
            if vr_.get():
                smax_session_creds["user"], smax_session_creds["pw"] = u_, p_
            dlg_.destroy()
            launch(u_, p_)
        bb_ = tk.Frame(frm_, bg="#FFFFFF")
        bb_.grid(row=4, column=0, columnspan=2, sticky="e")
        ttk.Button(bb_, text="Cancel", command=dlg_.destroy).pack(side="left", padx=(0, 6))
        ttk.Button(bb_, text="Download Missing RFCs", style="DXC.TButton", command=go).pack(side="left")
        ep_.bind("<Return>", go)
        (ep_ if vu_.get() else eu_).focus_set()

    def _oa_fetch_poll():
        try:
            rc_, out_ = oa_fetch_q.get_nowait()
        except queue.Empty:
            root.after(500, _oa_fetch_poll)
            return
        oa_fetch.configure(state="normal")
        logging.getLogger("fwaudit").info("Online Run Audit SMAX fetch (rc=%s):\n%s", rc_, out_[-4000:])
        oa_tabs["warn"].insert("", 0, values=("SMAX", (out_.strip().splitlines() or [""])[-1][:400]))
        if rc_ == 0:
            if messagebox.askyesno("SMAX Download Complete", "Finished downloading RFC sheets from SMAX.\n\n"
                                   "Re-run the audit on the same AlgoSec changes now (no new AlgoSec calls)?"):
                _oa_rerun()
        elif rc_ == 2:
            smax_session_creds["pw"] = ""
            messagebox.showerror("SMAX Login Failed", "SMAX login failed. Check the username/password.")
        else:
            messagebox.showwarning("SMAX Fetch", "SMAX download finished with warnings (code %s). See the Warnings tab / system log." % rc_)

    def _oa_rerun():
        r_ = oa_state.get("res")
        if not r_:
            return
        ex_ = r_[0]
        a_ = oa_state["last_args"]
        rfc_ = oav["rfc"].get().strip() or a_["rfc"]
        smax_ = oav["smax"].get().strip() or a_["smax"]
        op_ = oav["op"].get().strip() or a_["op"]
        a_.update(rfc=rfc_, smax=smax_, op=op_)
        out_dir_ = os.path.join(_as_data_root(), "online_audit", "%s_to_%s_%s" % (ex_["from"], ex_["to"], _stamp()))
        a_["out_root"] = out_dir_

        def work(prog):
            prog(0, 1, "Re-running the PIR audit on the changes already pulled")
            ctx_, outs_ = run_audit([ex_["folder"]], rfc_, out_dir_, load_config(), None,
                                    progress=lambda t_: prog(0, 1, t_), smax_path=smax_ or None, operator=op_)
            outs_ = _sim_rename_outputs(outs_)
            return ex_, ctx_, outs_
        _pg_run("onaudit", work, _oa_done, "Re-running online audit…", lambda i, n, t: oa_prog.set(t))

    oa_copy_miss.configure(command=_oa_copy_missing)
    oa_copy_dl.configure(command=_oa_copy_dl)
    oa_fetch.configure(command=_oa_fetch)
    oa_rerun.configure(command=_oa_rerun)

    def _oa_show_results():
        r_ = oa_state.get("res")
        if not r_:
            return
        if not messagebox.askyesno("Show in Audit Results", "Load this online audit into Audit Results? It replaces the results "
                                   "currently shown there (the offline Run Audit tab's summary cards also show this run)."):
            return
        _apply_ctx_to_gui(r_[1], r_[2])
        last_ctx_holder["online_ctx"] = r_[1]           # provenance: this audit came from AlgoSec (simulated or live)
        select_page("results")

    oa_run.configure(command=_oa_run)
    oa_load.configure(command=_oa_show_results)
    oa_folder_btn.configure(command=lambda: oa_state.get("res") and oa_state["res"][2] and _open_path(os.path.dirname(oa_state["res"][2][0])))
    as_state["listeners"].append(lambda: oa_banner())
    p_oa.bind("<Map>", lambda _e: (oav["rfc"].get() or oav["rfc"].set(var["rfc"].get()),
                                   oav["op"].get() or oav["op"].set(_ov_user() or "")), add="+")

    # --- Worker & Polling ---
    q = queue.Queue()

    class QueueHandler(logging.Handler):
        def emit(self, record):
            q.put(("log", record.getMessage()))

    def worker(a):
        try:
            cfg = load_config()
            setup_logging(cfg, console=False, extra_handler=QueueHandler())
            ctx, outs = run_audit(
                a["algosec"], a["rfc"] or None, a["out"], cfg, a["date"] or None,
                smax_path=a["smax"] or None, operator=a["operator"] or None,
            )
            record_system_event(a.get("operator") or "Operator", get_user_role(a.get("operator") or ""), "Feature", "RUN_AUDIT", "SUCCESS", "%d rules | %s" % (len(ctx.rules), ctx.status))
            q.put(("done", (ctx, outs)))
        except Exception as e:
            logging.getLogger("fwaudit").error("Run failed:\n%s", traceback.format_exc())
            record_system_event(a.get("operator") or "Operator", get_user_role(a.get("operator") or ""), "Error", "RUN_AUDIT", "FAILED", str(e))
            q.put(("error", str(e)))

    def _apply_ctx_to_gui(ctx, outs):
        last_ctx_holder["ctx"] = ctx
        last_outputs["daily"] = outs[0]
        last_outputs["audit"] = outs[1] if len(outs) > 1 else None
        last_outputs["folder"] = os.path.dirname(outs[0])
        daily_btn.configure(state="normal")
        audit_btn.configure(state="normal")
        html_btn.configure(state="normal")
        cleanup_btn.configure(state="normal")
        s = collections.Counter(ctx.verdicts[r.uid].status for r in ctx.rules)
        kpi_vars["total"].set(str(len(ctx.rules)))
        kpi_vars["yes"].set(str(s["YES"]))
        kpi_vars["no"].set(str(s["NO"]))
        kpi_vars["review"].set(str(s["REVIEW"]))
        kpi_vars["risky"].set(str(sum(1 for r in ctx.rules if ctx.verdicts[r.uid].risky_rule)))
        draw_compliance_bar(s["YES"], s["NO"], s["REVIEW"], s["N/A"])
        miss_list = sorted(set(n for ru in ctx.rules for n in ru.chain if n not in ctx.sheets))
        missing_rfcs_holder["list"] = miss_list
        if miss_list:
            miss_lbl_var.set("Missing RFC Sheets: %d" % len(miss_list))
            copy_miss_btn.configure(state="normal")
            smax_dl_btn.configure(state="normal")
            smax_fetch_btn.configure(state="normal")
        else:
            miss_lbl_var.set("Missing RFC Sheets: 0 (All Present)")
            copy_miss_btn.configure(state="disabled")
            smax_dl_btn.configure(state="disabled")
            smax_fetch_btn.configure(state="disabled")
        dis_n = sum(1 for ru in ctx.rules if ru.enabled is False)
        nodesc_n = sum(1 for ru in ctx.rules if not ru.description.strip())
        if dis_n or nodesc_n:
            comp_lbl_var.set(comp_lbl_var.get() + "  |  Hygiene: %d Disabled, %d Blank Desc" % (dis_n, nodesc_n))
        for item in fw_tree.get_children():
            fw_tree.delete(item)
        by_fw = collections.OrderedDict((td.name, []) for td in ctx.tabs)
        for ru in ctx.rules:
            by_fw[ru.tab].append(ru)
        for fname, frs in by_fw.items():
            if frs:
                fs = collections.Counter(ctx.verdicts[x.uid].status for x in frs)
                fw_tree.insert(
                    "", "end",
                    values=(fname, len(frs), fs["YES"], fs["NO"], fs["REVIEW"], sum(1 for x in frs if ctx.verdicts[x.uid].risky_rule)),
                )
        pill_bg = "#DCFCE7" if ctx.status == "PASS" else ("#FEE2E2" if ctx.status == "ATTENTION REQUIRED" else "#FEF3C7")
        pill_fg = "#15803D" if ctx.status == "PASS" else ("#B91C1C" if ctx.status == "ATTENTION REQUIRED" else "#B45309")
        status_pill.configure(text=ctx.status, bg=pill_bg, fg=pill_fg)
        cached_results.clear()
        for r in ctx.rules:
            v = ctx.verdicts[r.uid]
            rec = smax_record(ctx.smax, r, ctx.cfg)
            exp_val = (rec.get("expiry") or "Permanent") if rec is not None else ""
            exp_st = expiry_status(exp_val, ctx.report_date)
            if isinstance(exp_val, (datetime.date, datetime.datetime)):
                exp_val = exp_val.strftime("%d-%b-%Y")
            if exp_st in ("EXPIRED",) or exp_st.startswith("EXPIRING SOON"):
                exp_val = "%s [%s]" % (exp_val, exp_st)
            cached_results.append(
                (
                    (
                        r.tab, r.name, ", ".join("RFC" + n for n in r.chain),
                        r.time.strftime("%Y-%m-%d %H:%M") if r.time else r.time_text,
                        r.src.summary(3) if r.src else "", r.dst.summary(3) if r.dst else "",
                        r.ports.fmt() or ", ".join(r.svc_tokens), v.status,
                        ("" if v.status == "NO" else (v.pir_cause or classify_pir_cause(v, r))),
                        ", ".join(v.risky_ports), str(exp_val), ctx.owners[r.uid][0], v.detail,
                    ),
                    v.status,
                    r.time,
                    {"disabled": (r.enabled is False), "no_desc": (not r.description.strip()), "deny": r.is_deny, "change_type": r.change_type.lower(), "uid": r.uid},
                )
            )
        _cause_counts = collections.Counter(x[0][res_col_idx["Root Cause"]] for x in cached_results if x[0][res_col_idx["Root Cause"]])
        flt_cause_combo.configure(values=["All causes"] + [c for c, _n in _cause_counts.most_common()])
        flt_cause.set("All causes")
        avail_dates = sorted(set(x[2].strftime("%Y-%m-%d") for x in cached_results if x[2] is not None))
        from_date_cb.configure(values=avail_dates)
        to_date_cb.configure(values=avail_dates)
        populate_results()
        refresh_jobs()
        refresh_compliance()
        # Update Overview KPIs, charts, sidebar badges & historical diff
        nav_counts["results_var"].set(str(len(ctx.rules)))
        nav_counts["dash_var"].set("%d YES" % s["YES"] if s["YES"] else "")
        exp_n_cnt = 0
        for r in ctx.rules:
            _rc = smax_record(ctx.smax, r, ctx.cfg)
            if _rc and expiry_status(_rc.get("expiry"), ctx.report_date) == "EXPIRED":
                exp_n_cnt += 1
        diff = compare_with_previous_run(ctx, last_outputs["folder"] or var["out"].get().strip())
        ov_kpis["total"].set(str(len(ctx.rules)))
        ov_kpis["yes"].set(str(s["YES"]))
        ov_kpis["no"].set(str(s["NO"]))
        ov_kpis["review"].set(str(s["REVIEW"]))
        ov_kpis["risky"].set(str(sum(1 for r in ctx.rules if ctx.verdicts[r.uid].risky_rule)))
        ov_kpis["removed"].set(str(sum(1 for r in ctx.rules if r.removed)))
        ov_kpis["edited"].set(str(sum(1 for r in ctx.rules if r.edited)))
        ov_kpis["expired"].set(str(exp_n_cnt))
        ov_kpis["missing_rfc"].set(str(len(miss_list)))
        ov_kpis["resolved"].set(str(diff["resolved"]))
        ov_kpis["regressed"].set(str(diff["new_rules"] + diff["regressed"]))
        ov_kpis["coverage"].set("%d/%d" % (ctx.coverage_summary[0], ctx.coverage_summary[1]))
        for _iid in inc_tree.get_children():
            inc_tree.delete(_iid)
        for _r in [x for x in ctx.rules if ctx.verdicts[x.uid].status in ("YES", "REVIEW")][:25]:
            _v = ctx.verdicts[_r.uid]
            inc_tree.insert("", "end", values=(_r.tab, _r.name, _v.status, _v.pir_cause or classify_pir_cause(_v, _r)))
        ov_meta_var.set(
            "Report Date: %s  •  Operator: %s  •  Compared vs backup: %s  •  Status: %s"
            % (ctx.report_date.strftime("%d-%b-%Y"), ctx.operator or "(not set)", diff["prev_file"] or "none yet", ctx.status)
        )
        for it in ch_tree.get_children():
            ch_tree.delete(it)
        for row_c in diff["changed"][:100]:
            ch_tree.insert("", "end", values=row_c)
        root.after(50, lambda: _draw_overview_charts(ctx))
        return s

    def poll():
        try:
            while True:
                kind, payload = q.get_nowait()
                if kind == "log":
                    logbox.configure(state="normal")
                    logbox.insert("end", payload + "\n")
                    logbox.see("end")
                    logbox.configure(state="disabled")
                elif kind == "merge_done":
                    _finish_master_merge(payload[0], payload[1])
                elif kind == "merge_err":
                    m_merge_btn.configure(state="normal")
                    messagebox.showerror("Consolidation Error", payload)
                elif kind == "smax_done":
                    rc, _rdir = payload
                    smax_fetch_btn.configure(state="normal")
                    refresh_badges()
                    if rc == 0:
                        if messagebox.askyesno("SMAX Download Complete", "Finished downloading RFC sheets from SMAX.\n\nRe-run the audit now?"):
                            start_run()
                    elif rc == 2:
                        smax_session_creds["pw"] = ""
                        messagebox.showerror("SMAX Login Failed", "SMAX login failed. Check your username/password in the Audit Execution Log.")
                    else:
                        messagebox.showwarning("SMAX Fetch", "SMAX download finished with warnings (code %s). Check the Audit Execution Log." % rc)
                elif kind == "error":
                    run_btn.configure(state="normal")
                    status_pill.configure(text="ERROR", bg=UI["bad_soft"], fg=UI["bad"])
                    set_busy(None)
                    sb_run_var.set("Last run failed — see Audit Execution Log")
                    messagebox.showerror("Problem", payload)
                else:
                    ctx, outs = payload
                    run_btn.configure(state="normal")
                    s = _apply_ctx_to_gui(ctx, outs)
                    set_busy(None)
                    _elapsed = __import__("time").monotonic() - run_clock.get("t0", __import__("time").monotonic())
                    sb_run_var.set("Last run %s  •  %d rules  •  %d YES  •  %d REVIEW  •  %.1fs" % (
                        datetime.datetime.now().strftime("%H:%M"), len(ctx.rules), s["YES"], s["REVIEW"], _elapsed))
                    toast(
                        "Audit complete — %s" % ctx.status.title(),
                        "%d rules checked: %d YES · %d NO · %d REVIEW. Workbooks saved to %s"
                        % (len(ctx.rules), s["YES"], s["NO"], s["REVIEW"], os.path.dirname(outs[0])),
                        "ok" if ctx.status == "PASS" else ("bad" if s["YES"] else "warn"),
                        action=("View deviations", lambda: jump_to_results("YES")) if s["YES"] else
                        ("Open results", lambda: select_page("results")),
                        ms=9000,
                    )
        except queue.Empty:
            pass
        root.after(150, poll)

    def go():
        if not var["algosec"].get().strip():
            messagebox.showwarning("Missing input", "Choose the AlgoSec reports folder.")
            return
        a = dict((k, var[k].get().strip()) for k in var)
        a["algosec"] = [a["algosec"]]
        a["date"] = date_var.get().strip()
        try:
            with open(state_path, "w", encoding="utf-8") as f:
                json.dump(dict((k, var[k].get().strip()) for k in var), f)
        except OSError:
            pass
        logbox.configure(state="normal")
        logbox.delete("1.0", "end")
        logbox.configure(state="disabled")
        run_btn.configure(state="disabled")
        status_pill.configure(text="RUNNING…", bg=UI["primary_soft"], fg=UI["primary_hover"])
        set_busy("Running audit…")
        run_clock["t0"] = __import__("time").monotonic()
        threading.Thread(target=worker, args=(a,), daemon=True).start()

    run_clock = {}
    run_btn.configure(command=go)

    # ---- Command palette (Ctrl+K), keyboard shortcuts, F1 cheat-sheet ----
    def _need_ctx(fn, what="this"):
        def _w():
            if last_ctx_holder.get("ctx") is None:
                toast("Run an audit first", "%s needs audit results." % what, "warn")
                return
            fn()
        return _w

    def _open_out(key):
        def _w():
            p_ = last_outputs.get(key)
            if not p_:
                toast("Nothing to open yet", "Run an audit to create the workbooks.", "warn")
                return
            _open_path(p_)
        return _w

    def _palette_commands():
        cmds = []
        for i, (k, lbl, icon, sub) in enumerate(nav_items):
            sc = ("Ctrl+%d" % (i + 1)) if i < 9 else ("Ctrl+0" if i == 9 else "")
            cmds.append(("Go to %s" % lbl, sub, sc, (lambda kk=k: select_page(kk))))
        cmds += [
            ("Run audit", "Check AlgoSec changes against RFC port sheets", "F5", go),
            ("Show PIR deviations (YES)", "Results filtered to YES", "", _need_ctx(lambda: jump_to_results("YES"), "Filtering")),
            ("Show rules needing review", "Results filtered to REVIEW", "", _need_ctx(lambda: jump_to_results("REVIEW"), "Filtering")),
            ("Show high-risk rules", "Risky ports, ANY, /16+ subnets", "", _need_ctx(lambda: jump_to_results("Risky Only"), "Filtering")),
            ("Open daily consolidated workbook", "", "", _open_out("daily")),
            ("Open RFC audit workbook", "", "", _open_out("audit")),
            ("Open output folder", "", "", _open_out("folder")),
            ("Export filtered results to Excel", "Current Results view", "Ctrl+E", _need_ctx(export_filtered_xlsx, "Export")),
            ("Export filtered results to CSV", "Current Results view", "", _need_ctx(export_filtered_csv, "Export")),
            ("Export executive HTML summary", "", "", _need_ctx(export_html_ui, "Export")),
            ("Export PDF sign-off summary", "", "", _need_ctx(export_pdf_ui, "Export")),
            ("Export executive trend HTML", "", "", _need_ctx(export_trend_html_ui, "Export")),
            ("Export expiry cleanup workbook", "", "", _need_ctx(export_cleanup_ui, "Export")),
            ("Export compliance scorecard (xlsx)", "", "", _need_ctx(export_comp_xlsx_ui, "Export")),
            ("Show App & Owner matrix", "", "", _need_ctx(show_app_matrix_ui, "The matrix")),
            ("Override verdict of selected rule", "Maker-checker false-positive override", "", override_rule_ui),
            ("Review pending overrides", "", "", review_overrides_ui),
            ("Re-export workbooks with overrides", "", "", _need_ctx(reexport_with_overrides_ui, "Re-export")),
            ("Copy missing RFC numbers", "", "", _need_ctx(copy_missing_rfcs, "Copying")),
            ("AlgoSec: extract changes by date", "Selected firewalls, chosen dates", "", lambda: (select_page("algosec"), _as_changes() if as_state["client"] else toast("Connect to AlgoSec first", "", "warn"))),
            ("AlgoSec: daily review (sync + diff)", "", "", lambda: (select_page("algosec"), _as_daily() if as_state["client"] else toast("Connect to AlgoSec first", "", "warn"))),
            ("AlgoSec: rule tightening (unused IPs / ports)", "FireFlow drafts, not submitted", "", lambda: (select_page("algosec"), _as_tighten() if as_state["client"] else toast("Connect to AlgoSec first", "", "warn"))),
            ("AlgoSec: policy optimisation", "Unused, shadowed, risky…", "", lambda: (select_page("algosec"), _as_optimize() if as_state["client"] else toast("Connect to AlgoSec first", "", "warn"))),
            ("Toggle dark SOC theme", "Overview dashboard", "Ctrl+Shift+D", _toggle_soc_theme),
            ("Run built-in self-test", "", "", lambda: (select_page("cfg"), run_selftest_ui())),
            ("Run audit QA benchmark", "142 synthetic cases", "", lambda: (select_page("cfg"), run_qa_ui())),
            ("Lock session / sign out", "", "Ctrl+L", lock_session_ui),
            ("Keyboard shortcuts", "", "F1", show_shortcuts),
        ]
        return cmds

    palette_state = {"win": None}

    def _match(q, label, hint):
        if not q:
            return 1.0
        hay = (label + " " + hint).lower()
        toks = q.lower().split()
        if all(t in hay for t in toks):
            lab = label.lower()
            return 3.0 if lab.startswith(q.lower()) else (2.0 if q.lower() in lab else 1.5)
        # subsequence fuzzy match on the label
        it = iter(label.lower())
        if all(ch in it for ch in q.lower().replace(" ", "")):
            return 0.5
        return 0.0

    def open_palette(_e=None):
        if palette_state["win"] is not None:
            try:
                palette_state["win"].destroy()
            except Exception:
                pass
        cmds = _palette_commands()
        w = tk.Toplevel(root)
        palette_state["win"] = w
        w.overrideredirect(True)
        try:
            w.attributes("-topmost", True)
        except Exception:
            pass
        w.configure(bg=UI["border_strong"])
        pw, ph = _px(640), _px(430)
        px_ = root.winfo_rootx() + (root.winfo_width() - pw) // 2
        py_ = root.winfo_rooty() + _px(90)
        w.geometry("%dx%d+%d+%d" % (pw, ph, px_, py_))
        box_ = tk.Frame(w, bg=UI["card"])
        box_.pack(fill="both", expand=True, padx=1, pady=1)
        top_ = tk.Frame(box_, bg=UI["card"], padx=14, pady=10)
        top_.pack(fill="x")
        tk.Label(top_, text="⌘", bg=UI["card"], fg=UI["primary"], font=("Segoe UI", 13, "bold")).pack(side="left")
        qv = tk.StringVar()
        ent = tk.Entry(top_, textvariable=qv, relief="flat", bg=UI["card"], fg=UI["ink"],
                       insertbackground=UI["ink"], font=("Segoe UI", 12))
        ent.pack(side="left", fill="x", expand=True, padx=(10, 0))
        tk.Label(top_, text="Esc", bg=UI["na_soft"], fg=UI["muted"], font=("Segoe UI", 7, "bold"), padx=5).pack(side="right")
        tk.Frame(box_, bg=UI["border"], height=1).pack(fill="x")
        style.configure("Palette.Treeview", rowheight=_px(30), font=("Segoe UI", 10),
                        background=UI["card"], fieldbackground=UI["card"], foreground=UI["text"])
        style.map("Palette.Treeview", background=[("selected", UI["select"])], foreground=[("selected", UI["ink"])])
        lb = ttk.Treeview(box_, columns=("cmd", "key"), show="", style="Palette.Treeview", selectmode="browse")
        lb.column("cmd", width=480, stretch=True, anchor="w")
        lb.column("key", width=110, stretch=False, anchor="e")
        lb.tag_configure("hint", foreground=UI["text"])
        lb.pack(fill="both", expand=True, padx=8, pady=8)
        foot = tk.Label(box_, text="↑↓ navigate   •   Enter run   •   type to search rules, IPs or RFCs",
                        bg=UI["na_soft"], fg=UI["muted"], font=("Segoe UI", 8), anchor="w", padx=14, pady=4)
        foot.pack(fill="x", side="bottom")
        shown = []

        def refresh(*_):
            q = qv.get().strip()
            scored = [(s, i, c) for i, c in enumerate(cmds) for s in [_match(q, c[0], c[1])] if s > 0]
            scored.sort(key=lambda x: (-x[0], x[1]))
            shown[:] = [c for _s, _i, c in scored][:40]
            if q:
                shown.append(("Search rules for “%s”" % q, "Global search across all result fields", "Enter",
                              (lambda qq=q: (g_search_var.set(qq), gs_ent.configure(fg=UI["ink"]), _run_global_search()))))
            lb.delete(*lb.get_children())
            for i_, (lab, hint, sc, _fn) in enumerate(shown):
                lb.insert("", "end", iid=str(i_), values=("   " + lab + (("   ·   " + hint) if hint else ""), sc + "   "))
            if shown:
                lb.selection_set("0")
                lb.see("0")

        def close(_e=None):
            palette_state["win"] = None
            try:
                w.destroy()
            except Exception:
                pass

        def _cur():
            s_ = lb.selection()
            return int(s_[0]) if s_ else 0

        def run_sel(_e=None):
            if not shown:
                return "break"
            i_ = _cur()
            if i_ >= len(shown):
                return "break"
            fn = shown[i_][3]
            close()
            root.after(10, fn)
            return "break"

        def move(d):
            if not shown:
                return "break"
            nxt = max(0, min(len(shown) - 1, _cur() + d))
            lb.selection_set(str(nxt))
            lb.see(str(nxt))
            return "break"

        qv.trace_add("write", refresh)
        ent.bind("<Down>", lambda _e: move(1))
        ent.bind("<Up>", lambda _e: move(-1))
        ent.bind("<Next>", lambda _e: move(8))
        ent.bind("<Prior>", lambda _e: move(-8))
        ent.bind("<Return>", run_sel)
        lb.bind("<Double-1>", run_sel)
        lb.bind("<Return>", run_sel)
        for wid in (w, ent, lb):
            wid.bind("<Escape>", close)
        w.bind("<FocusOut>", lambda _e: root.after(120, lambda: (
            close() if palette_state["win"] is w and root.focus_get() not in (ent, lb) else None)))
        refresh()
        w.after(30, lambda: (w.focus_force(), ent.focus_set()))
        return "break"

    SHORTCUTS = [
        ("Ctrl + K", "Command palette — every page and action"),
        ("Ctrl + F", "Focus the global search box"),
        ("F5  /  Ctrl + R", "Run the audit"),
        ("Ctrl + 1 … 9, 0", "Jump to sidebar pages in order"),
        ("Ctrl + E", "Export the current Results view to Excel"),
        ("Enter  (in Results)", "Open the Rule Inspector for the selected rule"),
        ("Ctrl + Shift + D", "Toggle the dark SOC dashboard theme"),
        ("Ctrl + L", "Lock the session"),
        ("Esc", "Close the palette or an inspector window"),
        ("F1", "This cheat-sheet"),
    ]

    def show_shortcuts(_e=None):
        h = tk.Toplevel(root)
        h.title("Keyboard shortcuts")
        h.configure(bg=UI["card"])
        h.transient(root)
        h.resizable(False, False)
        h.bind("<Escape>", lambda _e: h.destroy())
        tk.Label(h, text="Keyboard shortcuts", bg=UI["card"], fg=UI["ink"], font=("Segoe UI", 13, "bold"),
                 padx=20, pady=14, anchor="w").pack(fill="x")
        tk.Frame(h, bg=UI["border"], height=1).pack(fill="x")
        g = tk.Frame(h, bg=UI["card"], padx=20, pady=12)
        g.pack(fill="both")
        for i, (k_, d_) in enumerate(SHORTCUTS):
            tk.Label(g, text=k_, bg=UI["na_soft"], fg=UI["ink"], font=("Consolas", 9, "bold"), padx=8, pady=2,
                     highlightthickness=1, highlightbackground=UI["border"]).grid(row=i, column=0, sticky="w", pady=4)
            tk.Label(g, text=d_, bg=UI["card"], fg=UI["text"], font=("Segoe UI", 9), padx=14).grid(row=i, column=1, sticky="w")
        ttk.Button(h, text="Close", command=h.destroy).pack(anchor="e", padx=20, pady=(0, 16))
        h.focus_force()
        return "break"

    def _focus_search(_e=None):
        gs_ent.focus_set()
        gs_ent.select_range(0, "end")
        return "break"

    def _kb_run(_e=None):
        if str(run_btn.cget("state")) != "disabled":
            go()
        return "break"

    def _kb_page(i):
        def _h(_e=None):
            if i < len(nav_items):
                select_page(nav_items[i][0])
            return "break"
        return _h

    root.bind_all("<Control-k>", open_palette)
    root.bind_all("<Control-K>", open_palette)
    root.bind_all("<Control-f>", _focus_search)
    root.bind_all("<F5>", _kb_run)
    root.bind_all("<Control-r>", _kb_run)
    root.bind_all("<F1>", show_shortcuts)
    root.bind_all("<Control-e>", lambda _e: (_need_ctx(export_filtered_xlsx, "Export")(), "break")[1])
    root.bind_all("<Control-D>", lambda _e: (_toggle_soc_theme(), "break")[1])
    root.bind_all("<Control-l>", lambda _e: (lock_session_ui(), "break")[1])
    for _i in range(10):
        root.bind_all("<Control-Key-%d>" % ((_i + 1) % 10), _kb_page(_i))
    gs_kbd.bind("<Button-1>", open_palette)
    sb_keys.bind("<Button-1>", show_shortcuts)
    res_tree.bind("<Return>", inspect_rule_popup)
    select_page("dash")
    refresh_badges()
    refresh_jobs()
    last_activity = {"ts": __import__("time").monotonic()}

    def _bump_activity(_ev=None):
        last_activity["ts"] = __import__("time").monotonic()

    root.bind_all("<Key>", _bump_activity, add="+")
    root.bind_all("<Button>", _bump_activity, add="+")
    root.bind_all("<Motion>", _bump_activity, add="+")

    def _check_idle():
        a = load_auth()
        mins = a.get("idle_minutes", 15)
        if a["enabled"] and mins > 0:
            if (__import__("time").monotonic() - last_activity["ts"]) >= mins * 60:
                last_activity["ts"] = __import__("time").monotonic()
                if not _show_login_modal(locked=True):
                    root.destroy()
                    return
                last_activity["ts"] = __import__("time").monotonic()
                refresh_user_list()
        root.after(15000, _check_idle)

    root.after(150, poll)
    root.after(15000, _check_idle)
    root.mainloop()
    return 0


# === command line ===
def main(argv=None):
    p = argparse.ArgumentParser(
        prog="fwaudit.py",
        description=(
            "Offline firewall change audit: AlgoSec reports vs RFC "
            "port sheets. No network, no AI."
        ),
    )
    p.add_argument(
        "--version", action="version", version="fwaudit %s" % VERSION
    )
    sub = p.add_subparsers(dest="cmd")
    r = sub.add_parser(
        "run",
        help=(
            "build the daily consolidated workbook and the RFC audit"
            " workbook"
        ),
    )
    r.add_argument(
        "--algosec",
        nargs="+",
        required=True,
        metavar="PATH",
        help="AlgoSec .xlsx files and/or folders",
    )
    r.add_argument(
        "--rfc",
        metavar="FOLDER",
        help="folder with the RFC port sheets (RFC_<9 digits>.xlsx)",
    )
    r.add_argument(
        "--out",
        default="output",
        metavar="FOLDER",
        help="where to write the two workbooks",
    )
    r.add_argument(
        "--smax",
        metavar="FILE_OR_FOLDER",
        help="SMAX export (.xlsx/.csv); no SMAX login is used",
    )
    r.add_argument(
        "--date",
        metavar="DD-MM-YYYY",
        help="report date (default: from the AlgoSec file names)",
    )
    r.add_argument(
        "--operator",
        metavar="USER",
        help="operator User ID written to PREPARED BY and Job Log",
    )
    r.add_argument(
        "--config",
        metavar="FILE",
        help=(
            "config JSON (default: fwaudit_config.json next to this"
            " file)"
        ),
    )
    r.add_argument(
        "--overrides",
        metavar="FILE",
        help="reviewer overrides JSON (default: review.overrides_file if present)",
    )
    r.add_argument(
        "--no-overrides",
        action="store_true",
        help="ignore reviewer overrides (pure tool verdicts)",
    )
    r.add_argument(
        "--json",
        metavar="FILE",
        help="also write every verdict, explanation and evidence as JSON",
    )
    r.add_argument(
        "--fail-on-issues",
        action="store_true",
        help="exit code 3 when any final PIR ISSUE is YES (for schedulers/CI)",
    )
    mc = sub.add_parser(
        "consolidate",
        help="merge multiple daily consolidated workbooks into one master workbook",
    )
    mc.add_argument("--in", dest="in_dir", required=True, metavar="FOLDER", help="folder of Daily_Consolidated_*.xlsx files")
    mc.add_argument("--out", default="master_output", metavar="FOLDER", help="output folder")
    mc.add_argument("--format", default="both", choices=("both", "multitab", "flat"), help="export format")
    dc = sub.add_parser(
        "decom",
        help="scan AlgoSec rulebase dumps for decommissioned server IPs and export RFC sheet",
    )
    dc.add_argument("--rules", nargs="+", required=True, metavar="PATH", help="AlgoSec rulebase .xlsx/.csv files or folders")
    dc.add_argument("--ips", required=True, metavar="IP_OR_FILE", help="IPs/CIDRs (comma-separated) or path to .txt/.csv/.xlsx file")
    dc.add_argument("--out", default="RFC_Decommission_Impact.xlsx", metavar="FILE", help="output .xlsx path")
    dc.add_argument("--config", metavar="FILE", help="optional config JSON")
    op = sub.add_parser(
        "optimize",
        help="analyze AlgoSec rulebase dumps for shadowed, duplicate, mergeable, and unused rules",
    )
    op.add_argument("--rules", nargs="+", required=True, metavar="PATH", help="AlgoSec rulebase .xlsx/.csv files or folders")
    op.add_argument("--out", default="Firewall_Rule_Optimization.xlsx", metavar="FILE", help="output .xlsx path")
    op.add_argument("--config", metavar="FILE", help="optional config JSON")
    sub.add_parser("gui", help="open the window (default)")
    sub.add_parser(
        "selftest",
        help="run a built-in check with generated sample files",
    )
    sub.add_parser(
        "qa",
        help="run the 142-case Audit QA & Validation benchmark",
    )
    args = p.parse_args(argv)
    cmd = args.cmd or "gui"
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    try:
        if cmd == "run":
            cfg = load_config(args.config)
            print(
                "Firewall Audit Tool v%s (offline). Log: %s"
                % (VERSION, setup_logging(cfg))
            )
            ctx, outs = run_audit(
                args.algosec,
                args.rfc,
                args.out,
                cfg,
                args.date,
                smax_path=args.smax,
                operator=args.operator,
                overrides_path="" if args.no_overrides else args.overrides,
            )
            if args.json:
                with open(args.json, "w", encoding="utf-8") as jf:
                    json.dump(results_to_dict(ctx), jf, indent=1, default=str)
                outs.append(args.json)
            s = collections.Counter(
                ctx.verdicts[x.uid].status for x in ctx.rules
            )
            print(
                "\nRules audited : %d (YES %d | NO %d | REVIEW %d |"
                " N/A %d)"
                % (
                    len(ctx.rules),
                    s["YES"],
                    s["NO"],
                    s["REVIEW"],
                    s["N/A"],
                )
            )
            print("Overall status: %s" % ctx.status)
            for sev, m in ctx.warnings:
                print(" [%s] %s" % (sev, m))
            ost = getattr(ctx, "override_stats", {}) or {}
            if any(ost.get(k) for k in ("applied", "pending", "stale")):
                print(
                    "Overrides     : %d applied | %d pending approval |"
                    " %d not applied (rule changed)"
                    % (len(ost.get("applied", [])), len(ost.get("pending", [])),
                       len(ost.get("stale", [])))
                )
            for o in outs:
                print("Written: %s" % o)
            if args.fail_on_issues and s["YES"]:
                return 3
            return 0
        if cmd == "consolidate":
            stats, outs = merge_consolidated_folder(args.in_dir, args.out, fmt=args.format)
            print("Merged %d file(s), %d tab(s), %d total rules." % (stats["files_read"], stats["tabs"], stats["total_rules"]))
            for o in outs:
                print("Written: %s" % o)
            return 0
        if cmd == "decom":
            cfg = load_config(args.config)
            res = scan_decommission_ips(args.rules, args.ips, cfg)
            out_p = export_decom_xlsx(res, args.out)
            del_n = sum(1 for m in res["matches"] if m["rfc_action"].startswith("DELETE"))
            print("Scanned %d file(s), %d rules -> %d matched (%d Delete, %d Edit)" % (
                res["files_scanned"], res["total_rules"], len(res["matches"]), del_n, len(res["matches"]) - del_n
            ))
            print("Written: %s" % out_p)
            return 0
        if cmd == "optimize":
            cfg = load_config(args.config)
            res = scan_rule_optimization(args.rules, cfg)
            out_p = export_optimization_xlsx(res, args.out)
            print("Scanned %d rule(s) -> Shadowed/Dup: %d | Mergeable: %d | Disabled/Unused: %d" % (
                res["total_rules"], len(res["shadowed"]), len(res["mergeable"]), len(res["cleanup"])
            ))
            print("Written: %s" % out_p)
            return 0
        if cmd == "gui":
            return run_gui()
        if cmd == "selftest":
            setup_logging(console=False)
            ok, lines = run_selftest()
            print("\n".join(lines))
            return 0 if ok else 1
        if cmd == "qa":
            setup_logging(console=False)
            ok, _qsum, lines = run_qa_benchmark(load_config())
            print("\n".join(lines))
            return 0 if ok else 1
        return 2
    except AuditError as e:
        print("\nProblem with the input: %s" % e)
        return 2
    except PermissionError as e:
        print(
            "\nCannot read or write a file (is it open in Excel?): %s"
            % e
        )
        return 2
    except KeyboardInterrupt:
        print("\nStopped.")
        return 1
    except Exception:
        logging.getLogger("fwaudit").error(
            "Unexpected error:\n%s", traceback.format_exc()
        )
        print(
            "\nUnexpected error. Details are in fwaudit.log next to"
            " this file."
        )
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())