(asdf:defsystem #:rbac
  :description "Role-based access control in Common Lisp"
  :author "Donnie Cameron <macnod@gmail.com>"
  :license "MIT License"
  :depends-on (:postmodern :cl-postgres :cl-ppcre :mgl-pax :dc-eclectic :p-log
                :dc-ds)
  :serial t
  :components ((:file "rbac-package")
                (:file "rbac")
                (:file "rbac-docs")
                (:file "exports")))
