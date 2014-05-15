#Writing New libpoldiff Modules

*August 1, 2007*

##0. Introduction

libpoldiff is a library to be used in conjunction with libapol to find
"semantic" differences between policies. For the purposes of this HOWTO,
the term "semantic" refers to how the SELinux kernel would enforce
accesses. If two policies could ever be enforced differently then they
are defined to be semantically different.

libpoldiff operates by breaking a policy into various 'policy items'.
Examples of items are users, object classes, and type enforcement rules.
These items correspond to flags passed into the sediff program. So as to
be extensible, libpoldiff was designed to allow one to add new diff
modules (and hence additional flags to sediff). These modules should
operate independent of each other and without regard to ordering of
modules.

## 1. Library Overview

libpoldiff implements what we term "the generic diffing algorithm", akin
to a merge sort. The algorithm takes two ordered lists of items and
successively picks the first item from the lists. If the two match,
according to the items' comparison function, then they are deemed the
same. Otherwise the same ordering used to generate the lists may also be
used to determine if one was added or removed from the policy.

As an example, consider a diff of users for two hypothetical SELinux
policies, "orig.policy" and "updated.policy". Within orig.policy are
users adam\_u, charlie\_u, and dave\_u. updated.policy has the users
adam\_u, bob\_u, and charlie\_u. The first step of the generic diffing
algorithm is to get the ordered list of items. Let the ordering
algorithm be alphabetical order; thus the lists would be:

``` {.wiki}
 orig.policy    -> {adam_u, charlie_u, dave_u}
 updated.policy -> {adam_u, bob_u, charlie_u}
```

The algorithm picks the first item from each list and compares them. As
that "adam\_u" is the same as "adam\_u", the algorithm accepts them as
the same and continues. The next two items are "charlie\_u" and
"bob\_u". The ordering functions finds "bob\_u" to be "earlier" than
"charlie\_u" (because it appears earlier alphabetically), "bob\_u" is
marked as item added to updated.policy. The algorithm keeps "charlie\_u"
from the first policy but advances the pointer for the second list.
These "charlie\_u" are the same. The remaining type, "dave\_u", has no
complement in the second list and is thus marked as removed.

Of course, finding differences for users is not as simple as comparing
their names. In addition one must also examine the roles assigned to
them as well. Comparing names was a "shallow diff"; checking roles is a
"deep diff". The deep diff must look at all aspects of the two items to
determine if they are the same, modified, modified-by-adding-a-type, or
modified-by-removing-a-type. (At this time the users' allowed MLS ranges
and default range would also be checked.)

To complicate things, consider the aspect of type remapping. Type names
may be changed between the policies; they could also be joined into a
new type and conversely split. Thus one must be careful how the ordered
lists of types are generated. The functions type\_map\_lookup() and
type\_map\_lookup\_reverse() will prove essential.

## 2. Reporting Differences

If a difference was found, either via a shallow diff or a deep diff,
then an "item diff" struct must be created. If it the difference was
`added` or `removed` then libpoldiff's poldiff\_do\_item\_diff() will
call the item diff creation function. If instead the difference was
found within the deep diff comparison function then that function is
responsible for creating the item diff struct. The item diff struct is
used by each item's to\_string() function to create a human-readable
report.

## 3. Complete Walkthrough

The following walkthrough describes the process for writing a diff for
items between the original and modified policies. The shallow diff is to
see if a type in the original policy exists in the modified policy, with
respect to the type map. The deep diff determines if the types have the
same set of attributes.

### 3a. Public Header

Create a new file, libpoldiff/include/poldiff/type\_diff.h, to declare
publicly accessible functions. At least three functions must exist here:

``` {.wiki}
  extern void poldiff_type_get_stats(poldiff_t *diff, size_t stats[5]);
  extern apol_vector_t *poldiff_get_type_vector(poldiff_t *diff);
  extern poldiff_form_e *poldiff_type_get_form(const void *type);
  extern char *poldiff_type_to_string(poldiff_t *diff, const void *type);
```

(The reason for using a void \* in poldiff\_type\_to\_string() will
become apparant in section 3d.) Also in this file, declare an opaque
object to hold a single type difference:

``` {.wiki}
  typedef struct poldiff_type poldiff_type_t;
```

Once a user gets a vector of poldiff\_type\_t objects, via
poldiff\_get\_type\_vector(), he may want to do a number of things with
it. He could print it via poldiff\_type\_to\_string() or get its form;
or just get the type's name, list of added attributes, or list of
removed attributes. Therefore add these three functions to type\_diff.h:

``` {.wiki}
  extern const char *poldiff_type_get_name(poldiff_type_t *type);
  extern apol_vector_t *poldiff_type_get_added_attribs(poldiff_type_t *type);
  extern apol_vector_t *poldiff_type_get_removed_attribs(poldiff_type_t *type);
```

As a convenience to developers, one should only need to \#include the
public poldiff.h to pick up all diff modules. Modify
libpoldiff/include/poldiff/poldiff.h in the vicinity of line 187:

``` {.wiki}
  #include <poldiff/type_diff.h>
```

Finally, modify libpoldiff/include/poldiff/Makefile.am by adding an
entry for type\_diff.h.

### 3b. Protected Header

There will be functions accessible only between library files (i.e.,
protected functions). To distinguish public functions from those that
are protected, do not prefix these with `poldiff_`. Create a new file,
libpoldiff/src/type\_internal.h, that declares protected routines.
libpoldiff requires these four functions to exist:

``` {.wiki}
  apol_vector_t *type_get_items(poldiff_t *diff, apol_policy_t *policy);
  int type_new_diff(poldiff_t *diff, poldiff_form_e form, const void *item);  
  int type_comp(const void *x, const void *y, poldiff_t *diff);
  int type_deep_diff(poldiff_t *diff, const void *x, const void *y);
```

Associated with the computed list of poldiff\_type\_t objects is a
summary structure. Check that libpoldiff/src/poldiff\_internal.h has
declare a `struct poldiff_type_summary`, then add the following line to
the protected header:

``` {.wiki}
  typedef struct poldiff_type_summary poldiff_type_summary_t;
```

As with all other poldiff objects, you will need a constructor and a
destructor:

``` {.wiki}
  poldiff_type_summary_t *type_create(void);
  void type_destroy(poldiff_type_summary_t **ts);
```

As a convenience to developers, one should only need to \#include the
protected poldiff\_internal.h to pick up all diff modules. Modify
libpoldiff/src/poldiff\_internal.h in the vicinity of line 50:

``` {.wiki}
  #include "type_internal.h"
```

Finally, modify libpoldiff/src/Makefile.am by adding an entry for
type\_internal.h.

### 3c. Implementing Functions

Create a new file, libpoldiff/src/type\_diff.c, to implement all public,
protected, and any necessary private functions. First declare the
contents of the structures:

``` {.wiki}
  struct poldiff_type_summary {
      size_t num_added;
      size_t num_removed;
      size_t num_modified;
      apol_vector_t *diffs;    /* vector of poldiff_type_t */
  };
  struct poldiff_type {
      char *name;
      poldiff_form_e form;
      apol_vector_t *added_attribs;    /* vector of char* */
      apol_vector_t *removed_attribs;  /* vector of char* */
  };
```

The public functions are easy to write.

-   poldiff\_type\_get\_stats() fetches the fields
    diff-\>type\_diffs-\>num\_added, diff-\>type\_diffs-\>num\_removed,
    and diff-\>type\_diffs-\>num\_modified.

-   poldiff\_type\_get\_form() fetches an individual result's form. Note
    that you must first cast the second parameter from void\* to a
    poldiff\_type\_t\*, because this function operates upon items
    returned by poldiff\_get\_type\_vector().

-   poldiff\_type\_to\_string() returns an allocated string akin to
    poldiff\_user\_to\_string(). Note that you must first cast the
    second parameter from void\* to a poldiff\_type\_t\*, because this
    function operates upon items returned by
    poldiff\_get\_type\_vector().

-   poldiff\_get\_type\_vector() returns diff-\>type\_diffs-\>diffs.

The rest of the public functions are accessors into a poldiff\_type\_t
object.

The protected functions are more difficult.

-   type\_create() and type\_destroy() affect a
    poldiff\_type\_summary\_t object.

-   The other protected functions are described in section 3e.

Finally, modify libpoldiff/src/Makefile.am by adding an entry for
type\_diff.c.

### 3d. Adding Hooks to Diff Module {#a3d.AddingHookstoDiffModule}

The main library now needs to create and destroy the
poldiff\_type\_summary\_t object and to actually diff types. Make these
changes to libpoldiff/src/poldiff.c:

-   Create a poldiff\_type\_summary\_t object by calling type\_create()
    within poldiff\_create().

-   Destroy the summary by calling type\_destroy() within
    poldiff\_destroy().

-   To enforce that all diff modules have the requisite public and
    protected functions, one must fulfill the requirements as given by a
    poldiff\_item\_record, as defined on line 41. The first four
    callbacks are satisfied by the first four public functions, the
    remainder are met by protected functions. Thus add a new record to
    the item\_records[] array like so:

``` {.wiki}
    /* ... */
    {
        "type",
        POLDIFF_DIFF_TYPES,
        poldiff_type_get_stats,
        poldiff_get_type_vector,
        poldiff_type_get_form,
        poldiff_type_to_string,
        type_reset,
        type_get_items,
        type_comp,
        type_new_diff,
        type_deep_diff
    },
    /* ... */
```

Finally, for the public functions to be accessible through
libpoldiff.so, add this line to libpoldiff/src/libpoldiff.map under the
`global` category:

``` {.wiki}
  poldiff_type_*;
```

### 3e. General Idea for Diffing Types

Rather than comparing qpol\_type\_t pointers from one policy to another,
it is more convenient to convert those pointers to "pseudo-type values",
which are represented as uint32\_ts. These new values handle the type
mappings between policies. Whenever a difference is found, convert those
pseudo-type values back to the component qpol\_type\_t pointers. With
type splits and type joins, a single pseudo-type value may map to
multiple qpol\_type\_t pointers.

First look at type\_get\_items(). Its job is to return a sorted list of
unique items. Write it like this:

``` {.wiki}
    apol_vector_t *type_get_items(poldiff_t *diff, apol_policy_t *policy)
    {
        get an iterator of types from the policy
        allocate a new vector v
        for each item in the iterator,
            convert qpol_type_t* to uint32_t via type_map_lookup()
            append that uint32_t to v
        sort and unquify v
        return v
    }
```

type\_map\_lookup() needs a third parameter that says from which policy
the type originated. Use these lines to calculate the parameter:

``` {.wiki}
   if (policy == diff->orig_pol)
       which_pol = POLDIFF_POLICY_ORIG;
   else
       which_pol = POLDIFF_POLICY_MOD;
```

Now that you have a vector of pseudo-type values, all further functions
will need to be in terms of these values. libpoldiff will pass elements
from the type\_get\_items() vector into your protected functions. In
this walkthrough you will thus need to cast all values from void\* to
uint32\_t because type\_get\_items() returned a vector of uint32\_ts.
For example:

``` {.wiki}
    int type_comp(const void *x, const void *y,
                  poldiff_t *diff __attribute__((unused)))
    {
        uint32_t t1 = (uint32_t) x;
        uint32_t t2 = (uint32_t) y;
        return t1 - t2;
    }   

    int type_deep_diff(poldiff_t *diff, const void *x, const void *y)
    {
        uint32_t t1 = (uint32_t) x;
        uint32_t t2 = (uint32_t) y;
        apol_vector_t *v1 = type_map_lookup_reverse(diff, t1,
                                                    POLDIFF_POLICY_ORIG);
        apol_vector_t *v2 = type_map_lookup_reverse(diff, t2,
                                                    POLDIFF_POLICY_ORIG);
        apol_vector_t *added_attribs, *removed_attribs;
        let vector a1 = union of all attributes for all types in vector v1
        let vector a2 = union of all attributes for all types in vector v2
        sort and uniquify a1
        sort and uniquify a2
        for all attributes in a1 not in a2,
            append to removed_attribs those attributes
        for all attributes in a2 not in a1,
            append to added_attribs those attributes
        if a1 is not empty or a2 is not empty, then foreach type in v1,
            create a new poldiff_type_t
            set the poldiff_type_t's name to the type's name
            set the form to POLDIFF_FORM_MODIFIED
            clone added_attribs
            clone removed_attribs
            append the poldiff_type_t to diff->type_diffs->diffs
        if no poldiff_type_t was created
            return 0
        else
            return non-zero
    }

    int type_new_diff(poldiff_t *diff, poldiff_form_e form, const void *item)
    {
        uint32_t t = (uint32_t) item;
        apol_vector_t *v;
        if (form == POLDIFF_FORM_REMOVED)
            v = type_map_lookup(diff, t, POLDIFF_POLICY_ORIG);
        else
            v = type_map_lookup(diff, t, POLDIFF_POLICY_MOD);
        foreach type in v,
            create a new poldiff_type_t
            set the poldiff_type_t's name to the type's name
            set the form to form
            append the poldiff_type_t to diff->type_diffs->diffs
    }
```

One implementation of creating temporary vectors similar to
added\_attribs and removed\_attribs may be found at
libpoldiff/src/role\_diff.c:role\_deep\_diff().